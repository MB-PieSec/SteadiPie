#!/usr/bin/env python3
"""Fetch MSYS2 mingw64 runtime/development packages for the Linux MinGW
cross-build (and the CI cross/Wine job).

Downloads the exact pinned MSYS2 mingw64 package archives for the approved
Windows libraries (curl, OpenSSL, libsodium, libmaxminddb) and their runtime
dependency closure, verifies every archive's pinned SHA-256 checksum, extracts
them from verified file descriptors into a private staging directory and
swaps that tree into the requested mingw64 prefix (for example
/tmp/msys2/mingw64) with rollback on failure.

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
# Exact archive allowlist and integrity root for the cross-build dependency
# closure (curl, OpenSSL, libsodium, libmaxminddb and their runtime deps).
# Update deliberately when upgrading MSYS2 packages; never derive these
# values from a mirror database or listing at fetch time.
PACKAGES = {
    "mingw-w64-x86_64-brotli-1.2.1-2-any.pkg.tar.zst":
        "f5faf654d61ded9567e078f2976ebe31a142b9c00f84f8dbaf4632b758c49a08",
    "mingw-w64-x86_64-ca-certificates-20261123-2-any.pkg.tar.zst":
        "29b1ef08912abfeb0b02e6897bcffb2f2dc849c8889dc0ea1ee04f72e89df4eb",
    "mingw-w64-x86_64-cc-libs-16.2.0-9-any.pkg.tar.zst":
        "598b2ffd871d44c9af89ada8ebf79cbec173328cf1f6d5446e7626ffc0ae31d6",
    "mingw-w64-x86_64-curl-8.24.0-1-any.pkg.tar.zst":
        "71817f2e8a1cffadbfad7343fa4cfa8bf31cdac9d1c754f6070d3331670fe64c",
    "mingw-w64-x86_64-gettext-runtime-1.0-2-any.pkg.tar.zst":
        "3eedf443f19de20214241dcf82c1791ac5c962dc01538fc2c1e17a02d71d91de",
    "mingw-w64-x86_64-gmp-6.3.0-3-any.pkg.tar.zst":
        "5a179a5338dedb2cf75bb231fdafea22b3305699cfa041baccb75a7247370665",
    "mingw-w64-x86_64-gnutls-3.8.14-5-any.pkg.tar.zst":
        "0974564b73f860ccee3fb4b22d020445832dd12bfe2a9907ff6f439162ab5ba9",
    "mingw-w64-x86_64-libffi-3.8.3-1-any.pkg.tar.zst":
        "760633a988e63c378ca854e3d3fa474d4506efd6fca3c5f820128d8d83d965bf",
    "mingw-w64-x86_64-libgcc-16.2.0-9-any.pkg.tar.zst":
        "291462cc4399df2f1c0007d0d6d07add25e213f168d31db6f83dcc4e7be4f25f",
    "mingw-w64-x86_64-libiconv-1.19.1-1-any.pkg.tar.zst":
        "50e915aa36fdbe6c84acc8954e939275609ba051cdb4eeeff3884453c28efde0",
    "mingw-w64-x86_64-libidn2-2.3.8-5-any.pkg.tar.zst":
        "988a94544c71fd425edc9f6aea57dcd90f73057cf046a2d78c6cd5ac7d381af8",
    "mingw-w64-x86_64-libmaxminddb-1.12.2-2-any.pkg.tar.zst":
        "f982de475e0b20948ebcab45cc7916973ff027968dd1ea40ec042113b10948cc",
    "mingw-w64-x86_64-libpsl-0.23.3-1-any.pkg.tar.zst":
        "18fd9688fbacf1453cfa22a5e4869c8683955178355c0ad4724cf78035692996",
    "mingw-w64-x86_64-libsodium-1.0.22-3-any.pkg.tar.zst":
        "e8d8bc169fa122eccfc3e4252615937a62fa0bd6ca21ed4912bac48d6ed2f870",
    "mingw-w64-x86_64-libssh2-1.11.1-4-any.pkg.tar.zst":
        "8ffbe55f91bf85fda6b52a40db4d0ea100efd68dc8c7aede21db8cfdf0a9c50a",
    "mingw-w64-x86_64-libstdc++-16.2.0-9-any.pkg.tar.zst":
        "af33667bb8265bc908a2f363777fc03cc6e192f04b6cc0f342cda6c6a22af09b",
    "mingw-w64-x86_64-libtasn1-4.21.0-3-any.pkg.tar.zst":
        "cb8f7c1a8b75a3a095a4aaa090d2a51394b12236253cde7f6bcb0b677aa1a1a6",
    "mingw-w64-x86_64-libunistring-1.5-1-any.pkg.tar.zst":
        "0738a318261d8c7f77e47453d97aac9039f1c7b6068e64b2037005ae9f6a5859",
    "mingw-w64-x86_64-libwinpthread-14.0.0.r777.g38da246f8-2-any.pkg.tar.zst":
        "d91352e827624a80a91a11bc164453156ff51ef5628098c33ddb4d5316134d07",
    "mingw-w64-x86_64-nettle-4.0-1-any.pkg.tar.zst":
        "505773abfb4f3af514012e2926c11db6365299c7eda141d958a065740740dc86",
    "mingw-w64-x86_64-nghttp2-1.72.0-1-any.pkg.tar.zst":
        "15955daadaf394f1f7b2ece0c75673827284d9973d65b2a9caef8037378b31ae",
    "mingw-w64-x86_64-nghttp3-1.20.0-1-any.pkg.tar.zst":
        "ce03fc69bf223d2e96894472f6fff86a7fa18a1f0a552972b32d2759db7170cf",
    "mingw-w64-x86_64-ngtcp2-1.27.0-1-any.pkg.tar.zst":
        "b895f61c1ce715e037c4c511f28f8dc3ee7b4c78e435c8c2deefe396a651af44",
    "mingw-w64-x86_64-openssl-4.1.1-3-any.pkg.tar.zst":
        "2357ba49658fe45aa101c461ef02749388a60e4e79b30acf908b227846c42c2f",
    "mingw-w64-x86_64-p11-kit-0.26.6-2-any.pkg.tar.zst":
        "9d74855a1bf4cbf49cda685245f91d48a06021caf5846c4c358dcbfe4bb7e275",
    "mingw-w64-x86_64-tzdata-2026f-1-any.pkg.tar.zst":
        "ee33831fd41045555220d250a816a2a3a57116f8b1fb7f574bf3db7079299da2",
    "mingw-w64-x86_64-zlib-1.4-3-any.pkg.tar.zst":
        "5b9d8501886814d21a621635c28855737218c21dac97701a71b66e4ae8cd5e7e",
    "mingw-w64-x86_64-zstd-1.6.0-1-any.pkg.tar.zst":
        "a923bc374cafd840cc05d7a35cafe84b3a8623469afe47c847ebc77509f82d7d",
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
SHA256_RE = re.compile(r"[0-9a-f]{64}")
ARCHIVE_NAME_RE = re.compile(
    r"mingw-w64-x86_64-[a-z0-9][a-z0-9+._-]*-[0-9][A-Za-z0-9+._-]*-any"
    r"\.pkg\.tar\.zst")


def fail(message):
    print(f"fetch_windows_cross_deps: ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package_filename_ok(filename):
    return (isinstance(filename, str)
            and filename in PACKAGES
            and "/" not in filename
            and "\\" not in filename
            and pathlib.PurePosixPath(filename).name == filename
            and ARCHIVE_NAME_RE.fullmatch(filename) is not None)


def pinned_entries():
    entries = []
    for seed in SEEDS:
        if not any(filename.startswith(seed + "-") for filename in PACKAGES):
            fail(f"pinned package set is missing seed {seed}")
    for filename, digest in sorted(PACKAGES.items()):
        if not package_filename_ok(filename):
            fail(f"pinned package filename is not an allowlisted basename: "
                 f"{filename!r}")
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            fail(f"pinned package has invalid SHA-256: {filename!r}")
        entries.append((filename, digest))
    return entries


def check_private_file(path, label):
    path = pathlib.Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        fail(f"cannot inspect {label} {path}: {exc}")
    if stat.S_ISLNK(info.st_mode):
        fail(f"{label} must not be a symlink: {path}")
    if not stat.S_ISREG(info.st_mode):
        fail(f"{label} is not a regular file: {path}")
    if info.st_uid != os.geteuid():
        fail(f"{label} must be owned by the current user: {path}")


def check_private_dir(path, label, create=False):
    path = pathlib.Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not create:
            return path
        try:
            path.mkdir(parents=True, mode=0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            fail(f"cannot create {label} {path}: {exc}")
        try:
            path.chmod(0o700)
            info = path.lstat()
        except OSError as exc:
            fail(f"cannot prepare {label} {path}: {exc}")
    except OSError as exc:
        fail(f"cannot inspect {label} {path}: {exc}")
    if stat.S_ISLNK(info.st_mode):
        fail(f"{label} must not be a symlink: {path}")
    if not stat.S_ISDIR(info.st_mode):
        fail(f"{label} is not a directory: {path}")
    if info.st_uid != os.geteuid():
        fail(f"{label} must be owned by the current user: {path}")
    if info.st_mode & 0o022:
        fail(f"{label} must not be group/world-writable: {path}")
    return path


def prepare_private_cache(path):
    return check_private_dir(path, "cache path", create=True)


def download(url, dest, expected_sha256, retries=3):
    dest = pathlib.Path(dest)
    if not isinstance(expected_sha256, str) or \
            SHA256_RE.fullmatch(expected_sha256) is None:
        fail(f"refusing to download without a pinned SHA-256: {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    check_private_file(dest, "cached file")
    if dest.is_file() and sha256_file(dest) == expected_sha256:
        return
    tmp = dest.with_name(dest.name + ".part")
    check_private_file(tmp, "partial download")
    last = None
    for _ in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SteadiPie-ci"})
            with urllib.request.urlopen(req, timeout=120) as response, \
                    open(tmp, "wb") as out:
                shutil.copyfileobj(response, out)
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
    fail(f"cannot download {url}: {last}")


def fetch_package(cache, filename, expected_sha256):
    if not package_filename_ok(filename):
        fail(f"package filename is not allowlisted: {filename!r}")
    if not isinstance(expected_sha256, str) or \
            SHA256_RE.fullmatch(expected_sha256) is None:
        fail(f"missing pinned SHA-256 for {filename}")
    dest = cache / filename
    check_private_file(dest, "cached package")
    download(BASE_URL + filename, dest, expected_sha256=expected_sha256)
    actual = sha256_file(dest)
    if actual != expected_sha256:
        fail(f"SHA-256 mismatch for cached {filename}")
    return actual


def extract_zst(archive, dest_dir, expected_sha256):
    if not isinstance(expected_sha256, str) or \
            SHA256_RE.fullmatch(expected_sha256) is None:
        fail(f"refusing to extract without a pinned SHA-256: {archive}")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True, type=pathlib.Path,
                        help="mingw64 prefix directory to populate")
    parser.add_argument("--cache-dir", type=pathlib.Path, default=None,
                        help="private download cache directory (default: a "
                             "fresh user-private temporary directory)")
    args = parser.parse_args()
    prefix = pathlib.Path(os.path.abspath(os.fspath(args.prefix)))
    if prefix.parent == prefix:
        fail("prefix must not be the filesystem root")
    parent = check_private_dir(prefix.parent, "prefix parent", create=True)
    check_private_dir(prefix, "prefix", create=False)
    if shutil.which("tar") is None or shutil.which("zstd") is None:
        fail("tar and zstd are required (install the zstd package)")
    entries = pinned_entries()
    cache_ctx = None
    if args.cache_dir is None:
        cache_ctx = tempfile.TemporaryDirectory(prefix="steadipie-msys2-pkgs-")
        cache = pathlib.Path(cache_ctx.name)
        cache.chmod(0o700)
    else:
        cache = prepare_private_cache(args.cache_dir)

    try:
        print(f"fetch_windows_cross_deps: {len(entries)} packages from {BASE_URL}")
        verified = []
        for filename, expected in entries:
            verified.append((filename,
                             fetch_package(cache, filename, expected)))

        check_private_dir(parent, "prefix parent")
        check_private_dir(prefix, "prefix", create=False)
        stage = pathlib.Path(tempfile.mkdtemp(prefix=".msys2-extract-",
                                               dir=str(parent)))
        backup = None
        try:
            for filename, expected in verified:
                extract_zst(cache / filename, stage,
                            expected_sha256=expected)
            inner = stage / "mingw64"
            if inner.is_symlink() or not inner.is_dir():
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
