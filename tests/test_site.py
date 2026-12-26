#!/usr/bin/env python3
"""Static landing-page checks: generated HTML, local assets, release links,
CSP, and no hardcoded product name in the source template or builder."""
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def fail(message):
    print("FAIL:", message)
    return 1


def main():
    errors = []
    cmake = (ROOT / "CMakeLists.txt").read_text()
    product = re.search(r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', cmake, re.M).group(1)
    slug = re.search(r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', cmake, re.M).group(1)
    version = re.search(r"^project\([^)]*\bVERSION\s+([0-9.]+)", cmake, re.M).group(1)
    license_id = re.search(r'^set\(MW_PACKAGE_LICENSE "([^"]+)"', cmake, re.M).group(1)

    for rel in ("site/index.html.in", "scripts/build_site.py"):
        source = (ROOT / rel).read_text()
        if product in source or slug in source:
            errors.append(f"{rel} hardcodes the product name or slug")

    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / "site"
        run = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_site.py"),
                              str(out)], capture_output=True, text=True)
        if run.returncode != 0:
            errors.append(f"build_site.py failed: {run.stderr.strip()}")
        else:
            html_path = out / "index.html"
            if not html_path.is_file():
                errors.append("generated index.html missing")
                html = ""
            else:
                html = html_path.read_text()
            if re.search(r"@[A-Z][A-Z0-9_]+@", html):
                errors.append("unresolved template placeholder in generated HTML")
            if f"<title>{product}" not in html:
                errors.append("page title does not name the product")
            if f"{version} Beta · Linux" not in html:
                errors.append("page does not show the current version and Linux label")
            if license_id not in html:
                errors.append("page does not show the package license")

            csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"',
                            html)
            if not csp or "default-src 'self'" not in csp.group(1) or \
                    "connect-src 'none'" not in csp.group(1):
                errors.append("restrictive same-origin CSP missing")
            if "http://" in html:
                errors.append("insecure http:// URL in page")
            for pattern in (r'<link[^>]+href="https?://',
                            r'<script[^>]+src="https?://',
                            r'<img[^>]+src="https?://',
                            r'@import\s+url\(', r'url\(\s*["\']?https?://'):
                if re.search(pattern, html, re.I):
                    errors.append("page loads a remote resource")
            if re.search(r'\son[a-z]+\s*=', html, re.I):
                errors.append("inline event handler in page")
            if re.search(r'<script[^>]*>[^<]+</script>', html, re.I):
                errors.append("inline script in page")

            for asset in ("styles.css", "site.js", "assets/logo-mark.svg",
                          "assets/icon.svg", "assets/dashboard-protected-dark.png",
                          "fonts/Inter-Regular.ttf", "fonts/Inter-Medium.ttf",
                          "fonts/GeistMono-Regular.ttf",
                          "fonts/LICENSE-Inter.txt", "fonts/LICENSE-Geist.txt",
                          ".nojekyll"):
                if not (out / asset).is_file():
                    errors.append(f"missing generated asset: {asset}")

            for rel in re.findall(r'(?:src|href)="([^"#]+)"', html):
                if rel.startswith(("https://", "http://", "mailto:")):
                    continue
                if not (out / rel).is_file():
                    errors.append(f"broken local link: {rel}")

            base = (f"https://github.com/MB-PieSec/{product}/releases/download/"
                    f"v{version}/")
            expected = (
                f"{base}{slug}_{version}_amd64.deb",
                f"{base}{slug}-{version}-1.x86_64.rpm",
                f"{base}{slug}-{version}-1-x86_64.pkg.tar.zst",
                f"{base}SHA256SUMS",
                f"https://github.com/MB-PieSec/{product}/releases/tag/v{version}",
                f"https://github.com/MB-PieSec/{product}/blob/main/docs/RECOVERY.md",
            )
            for url in expected:
                if url not in html:
                    errors.append(f"missing required link: {url}")

            text = re.sub(r"<[^>]+>", " ", html)
            text = re.sub(r"\s+", " ", text)
            for phrase in ("Not a VPN", "Not an IP spoofer",
                           "Not anonymity software", "No telemetry"):
                if phrase not in text:
                    errors.append(f"missing honesty copy: {phrase}")
            for claim in ("zero leaks", "encrypted tunnel", "always armed",
                          "military-grade", "anonymous browsing", "undetectable",
                          "100% secure", "supercharge", "seamless", "revolutionary",
                          "game-changing"):
                if claim in text.lower():
                    errors.append(f"forbidden marketing claim: {claim}")
            if "example output" not in text:
                errors.append("self-test panel must be marked as example output")
            if "5 passed · 2 skipped · 0 failed" not in text:
                errors.append("self-test example does not show WebRTC and locale skips")
            if "load-unpacked" not in text:
                errors.append("unpacked browser extension limitation missing")
            if "Packages are unsigned" not in text:
                errors.append("unsigned package warning missing")

    if errors:
        for error in errors:
            print("FAIL:", error)
        print(f"site: {len(errors)} check(s) failed")
        return 1
    print("site: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
