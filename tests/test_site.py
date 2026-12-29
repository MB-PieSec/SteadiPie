#!/usr/bin/env python3
"""Static site checks: landing page, hosted docs, links, anchors, CSP and copy."""
import hashlib
import html
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True

EXPECTED_DOC_SLUGS = {
    "index", "install-test", "recovery", "settings-matrix", "changelog",
    "security", "firewall", "dns", "ip-endpoints", "geo", "leakcheck",
    "reputation", "launcher", "browser", "extension", "native-host", "hotkey",
    "shutdown", "threat-model", "diagnostics", "ipc-protocol", "privileges",
    "performance", "error-catalog", "durability", "ui-connection",
    "leftover-cleanup", "windows", "windows-install", "windows-vm",
}
EXCLUDED_DOC_SLUGS = {
    "behavior-baseline", "bug-index", "progress", "soak", "ui-tests",
}
CODE_BLOCK_RE = re.compile(r"<pre\b.*?</pre>|<code\b.*?</code>", re.S)


def relative_luminance(hex_color):
    value = hex_color.lstrip("#")
    channels = [int(value[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [
        c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
        for c in channels
    ]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast_ratio(a, b):
    high, low = sorted((relative_luminance(a), relative_luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def strip_code(text):
    return CODE_BLOCK_RE.sub("", text)


def ids_for(page_path, cache):
    if page_path not in cache:
        cache[page_path] = set(
            re.findall(r'\bid="([^"]+)"', strip_code(page_path.read_text()))
        )
    return cache[page_path]


def check_links(page_path, errors, cache):
    page = strip_code(page_path.read_text())
    for attr in ("href", "src"):
        for raw in re.findall(rf'\b{attr}="([^"]*)"', page):
            url = html.unescape(raw).strip()
            if not url or url.startswith(("https://", "http://", "mailto:", "tel:")):
                continue
            if url.startswith("//"):
                errors.append(f"{page_path.name}: protocol-relative URL {url}")
                continue
            path_part, _, frag = url.partition("#")
            path_part = path_part.split("?", 1)[0]
            if path_part.startswith("/"):
                errors.append(f"{page_path.name}: root-absolute URL breaks project Pages: {url}")
                continue
            target = page_path if not path_part else (page_path.parent / path_part).resolve()
            if path_part and not target.is_file():
                errors.append(f"{page_path.name}: broken local link {url}")
                continue
            if frag and target.is_file() and target.suffix == ".html":
                anchor = urllib.parse.unquote(frag)
                if anchor not in ids_for(target, cache):
                    errors.append(f"{page_path.name}: missing anchor #{anchor} in {target.name}")


def check_css_assets(out, errors):
    for css in (out / "styles.css", out / "docs" / "docs.css"):
        if not css.is_file():
            errors.append(f"missing stylesheet: {css.name}")
            continue
        text = css.read_text()
        if re.search(r"@import\s|url\(\s*[\"']?https?://", text, re.I):
            errors.append(f"{css.name}: remote CSS import or URL")
        for rel in re.findall(r"url\(\s*[\"']?([^\"')]+)", text):
            if not (css.parent / rel).resolve().is_file():
                errors.append(f"{css.name}: missing asset {rel}")


def markdown_checks(errors):
    spec = importlib.util.spec_from_file_location(
        "site_markdown", ROOT / "scripts" / "site_markdown.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def resolve(target, is_image=False):
        if target.startswith(("http://", "https://")) and is_image:
            return None
        return target

    sample = """# Title Here

## Duplicate
## Duplicate

**bold** *em* `a <b>` [link](other.html) [query](https://example.com/?a=1&region=us) <https://example.com>
<p><a href="https://example.com/?a=1&region=us">raw query</a></p>

> [!WARNING]
> Careful

| A | B |
|---|---|
| `x \\| y` | [site](https://example.com) |

- one
  - nested
"""
    body, headings = mod.MarkdownRenderer(resolve).render(sample)
    for needle in (
        'id="title-here"', 'id="duplicate"', 'id="duplicate-1"',
        "<strong>bold</strong>", "<em>em</em>", "<code>a &lt;b&gt;</code>",
        'href="other.html"', 'href="https://example.com"',
        'class="callout callout-warning"', 'class="table-wrap"',
        "<code>x | y</code>", "<ul><li><p>nested</p></li></ul>",
        'href="https://example.com/?a=1&amp;region=us"',
    ):
        if needle not in body:
            errors.append(f"markdown renderer missing expected output: {needle}")
    if body.count('href="https://example.com/?a=1&amp;region=us"') != 2:
        errors.append("markdown renderer broke a query-string link")
    if "®ion" in body:
        errors.append("markdown renderer corrupted query-string ampersand")
    if len(headings) != 3:
        errors.append("markdown renderer heading count mismatch")

    risky = """<div align="center">
<!-- hidden comment -->
<script>alert(1)</script>
<img/src="https://evil.example/x.png" onerror="alert(1)">
<svg/onload="alert(1)"></svg>
<a href="java&#x09;script:alert(1)">x</a>
<a href="javascript:alert(1)">x</a>
</div>"""
    body, _ = mod.MarkdownRenderer(resolve).render(risky)
    for bad in (
        "<script", "evil.example", "javascript:", "<!--", "hidden comment",
        "onerror", "onload", "<svg", "alert(1)",
    ):
        if bad in body:
            errors.append(f"markdown raw HTML sanitizer kept {bad}")


def placeholder_substitution_checks(errors):
    spec = importlib.util.spec_from_file_location(
        "build_site", ROOT / "scripts" / "build_site.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    rendered = mod.substitute_placeholders(
        '<meta content="@DOC_DESCRIPTION@"><body>@DOC_CONTENT@</body>',
        {"@DOC_DESCRIPTION@": "literal @DOC_CONTENT@ @DOC_SIDEBAR@",
         "@DOC_CONTENT@": "<b>raw</b>"})
    expected = ('<meta content="literal @DOC_CONTENT@ @DOC_SIDEBAR@">'
                '<body><b>raw</b></body>')
    if rendered != expected:
        errors.append(
            "build_site placeholder substitution rescanned a replacement value")

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "site").mkdir()
        for rel in ("site/docs_page.html.in", "site/docs.css",
                    "site/styles.css", "site/site.js"):
            (root / rel).write_text((ROOT / rel).read_text())
        (root / "note.md").write_text(
            "# Note\n\n"
            "Literal @DOC_CONTENT@ and @DOC_SIDEBAR@ in first paragraph.\n")
        mod.ROOT = root
        mod.DOC_PAGES = [("note.md", "note", "Note", "Group", "Sub")]
        out = root / "out"
        out.mkdir()
        failed = False
        try:
            mod.build_docs(
                out, "TestProduct", "1.2.3", "MIT",
                {"@MW_PRODUCT_NAME@": "TestProduct",
                 "@PROJECT_VERSION@": "1.2.3",
                 "@MW_PACKAGE_LICENSE@": "MIT"},
                "abc123")
        except SystemExit as exc:
            failed = True
            if "unresolved docs placeholder" not in str(exc):
                errors.append(f"unexpected docs placeholder error: {exc}")
        if not failed:
            errors.append(
                "build_site rescanned @DOC_CONTENT@/@DOC_SIDEBAR@ in description")
        if (out / "docs" / "note.html").exists():
            errors.append(
                "build_site wrote a docs page with unresolved placeholders")


def main():
    errors = []
    cmake = (ROOT / "CMakeLists.txt").read_text()
    product = re.search(r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', cmake, re.M).group(1)
    slug = re.search(r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', cmake, re.M).group(1)
    version = re.search(r"^project\([^)]*\bVERSION\s+([0-9.]+)", cmake, re.M).group(1)
    license_id = re.search(r'^set\(MW_PACKAGE_LICENSE "([^"]+)"', cmake, re.M).group(1)
    release_path = ROOT / "packaging" / "windows" / "release.sha256"
    release_text = release_path.read_text() if release_path.is_file() else ""
    release_match = re.search(
        r"^([0-9a-f]{64})  (" + re.escape(product) +
        r"-[0-9.]+-windows-x64\.zip)\s*$", release_text, re.M)
    if not release_match:
        errors.append("packaging/windows/release.sha256 missing or malformed")
        windows_zip, windows_sha = "", ""
    else:
        windows_sha, windows_zip = release_match.groups()
        expected_zip = f"{product}-{version}-windows-x64.zip"
        if windows_zip != expected_zip:
            errors.append(f"release.sha256 names {windows_zip}, expected {expected_zip}")
        built_zip = ROOT / "dist" / "windows" / windows_zip
        if built_zip.is_file():
            actual = hashlib.sha256(built_zip.read_bytes()).hexdigest()
            if actual != windows_sha:
                errors.append(
                    f"packaging/windows/release.sha256 does not match {built_zip.name}")

    for rel in (
        "site/index.html.in", "site/docs_page.html.in", "scripts/build_site.py",
        "scripts/site_markdown.py",
    ):
        source = (ROOT / rel).read_text()
        if product in source or slug in source:
            errors.append(f"{rel} hardcodes the product name or slug")

    markdown_checks(errors)
    placeholder_substitution_checks(errors)

    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / "site"
        run = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_site.py"), str(out)],
            capture_output=True, text=True,
        )
        if run.returncode != 0:
            errors.append(f"build_site.py failed: {run.stderr.strip()}")
        else:
            html_path = out / "index.html"
            if not html_path.is_file():
                errors.append("generated index.html missing")
                html_text = ""
            else:
                html_text = html_path.read_text()
            if re.search(r"@[A-Z][A-Z0-9_]+@", html_text):
                errors.append("unresolved template placeholder in generated HTML")
            if f"<title>{product}" not in html_text:
                errors.append("page title does not name the product")
            if f"{version} Beta · Linux + Windows preview" not in html_text:
                errors.append("page does not show the current version and Linux/Windows preview label")
            if license_id not in html_text:
                errors.append("page does not show the package license")

            csp = re.search(
                r'http-equiv="Content-Security-Policy" content="([^"]+)"', html_text)
            if not csp or "default-src 'self'" not in csp.group(1) or \
                    "connect-src 'none'" not in csp.group(1):
                errors.append("restrictive same-origin CSP missing")
            if "http://" in html_text:
                errors.append("insecure http:// URL in landing page")
            for pattern in (
                r'<link[^>]+href="https?://', r'<script[^>]+src="https?://',
                r'<img[^>]+src="https?://', r'@import\s+url\(',
                r'url\(\s*["\']?https?://',
            ):
                if re.search(pattern, html_text, re.I):
                    errors.append("landing page loads a remote resource")
            checked = strip_code(html_text)
            if re.search(r"\son[a-z]+\s*=", checked, re.I):
                errors.append("inline event handler in landing page")
            if re.search(r"<script[^>]*>[^<]+</script>", checked, re.I):
                errors.append("inline script in landing page")

            for asset in (
                "styles.css", "site.js", "assets/logo-mark.svg", "assets/icon.svg",
                "assets/dashboard-protected-dark.png", "fonts/Inter-Regular.ttf",
                "fonts/Inter-Medium.ttf", "fonts/GeistMono-Regular.ttf",
                "fonts/LICENSE-Inter.txt", "fonts/LICENSE-Geist.txt",
                ".nojekyll", "docs/docs.css",
            ):
                if not (out / asset).is_file():
                    errors.append(f"missing generated asset: {asset}")

            shots = sorted((ROOT / "docs" / "screenshots").glob("*.png"))
            for shot in shots:
                if not (out / "assets" / "screenshots" / shot.name).is_file():
                    errors.append(f"missing docs screenshot: {shot.name}")

            style_text = (out / "styles.css").read_text()
            colors = dict(re.findall(r"(--[a-z-]+):\s*(#[0-9a-fA-F]{6})", style_text))
            for bg_key in ("--bg", "--bg-deep", "--surface-raised"):
                if bg_key not in colors or "--text-muted" not in colors:
                    errors.append("missing muted/surface color tokens")
                    break
                if contrast_ratio(colors["--text-muted"], colors[bg_key]) < 6.0:
                    errors.append(f"muted text contrast below 6:1 on {bg_key}")
            if ".app-crop img" not in style_text:
                errors.append("hero screenshot crop rule missing")

            hero_actions = re.search(
                r'<div class="hero-actions">(.*?)</div>', html_text, re.S
            )
            if not hero_actions:
                errors.append("hero actions missing")
            else:
                actions = hero_actions.group(1)
                if f'href="#download">Download {version}</a>' not in actions:
                    errors.append("hero primary CTA is not a neutral download anchor")
                if not re.search(
                    r'href="docs/index\.html\?v=[0-9a-f]{12}">Read the docs</a>',
                    actions,
                ):
                    errors.append("hero docs CTA missing")
                if ".deb" in actions or "releases/download" in actions:
                    errors.append("hero CTA still assumes the .deb package")
            if 'class="app-crop"' not in html_text:
                errors.append("hero screenshot crop wrapper missing")
            if 'href="assets/dashboard-protected-dark.png"' not in html_text:
                errors.append("hero full-screenshot link missing")

            expected = (
                f"https://github.com/MB-PieSec/{product}/releases",
                "docs/index.html", "docs/index.html#donate",
                "docs/recovery.html", "docs/install-test.html",
                "docs/windows-install.html", "docs/windows-vm.html",
                "docs/leakcheck.html", "docs/threat-model.html",
                "docs/security.html", "docs/changelog.html",
            )
            for url in expected:
                if ".html" in url:
                    base, _, frag = url.partition("#")
                    pattern = re.escape(base) + r'(?:\?[^"#]+)?'
                    if frag:
                        pattern += "#" + re.escape(frag)
                    found = re.search(rf'href="{pattern}"', html_text)
                else:
                    found = f'href="{url}"' in html_text
                if not found:
                    errors.append(f"missing required link: {url}")
            if f"releases/tag/v{version}" not in html_text:
                errors.append(f"site does not link the {version} release notes")
            if windows_zip:
                win_zip_url = (f"https://github.com/MB-PieSec/{product}/releases/download/"
                               f"v{version}/{windows_zip}")
                win_setup = f"{product}-{version}-windows-x64-setup.exe"
                win_setup_url = (f"https://github.com/MB-PieSec/{product}/releases/download/"
                                 f"v{version}/{win_setup}")
                if win_zip_url not in html_text:
                    errors.append("landing page does not link the published Windows ZIP")
                if win_zip_url + ".sha256" not in html_text:
                    errors.append("landing page does not link the Windows ZIP SHA-256 sidecar")
                if win_setup_url not in html_text:
                    errors.append("landing page does not link the published Windows setup .exe")
                if win_setup_url + ".sha256" not in html_text:
                    errors.append("landing page does not link the Windows setup SHA-256 sidecar")
                if windows_zip not in html_text or win_setup not in html_text:
                    errors.append("landing page does not list both Windows downloads")
            if windows_sha and windows_sha in html_text:
                errors.append("landing page should leave the Windows SHA-256 to the sidecar")
            for phrase in (f"{version} Windows preview",
                           "real elevated Windows VM acceptance is still pending",
                           "unsigned"):
                if phrase not in html_text:
                    errors.append(f"honest preview note missing: {phrase}")
            deb_url = (f"https://github.com/MB-PieSec/{product}/releases/download/"
                       f"v{version}/{slug}_{version}_amd64.deb")
            if deb_url not in html_text:
                errors.append("landing page does not link the published Debian package")
            if (f"https://github.com/MB-PieSec/{product}/releases/download/"
                    f"v{version}/SHA256SUMS") not in html_text:
                errors.append("landing page does not link release SHA256SUMS")
            for pkg_url in (
                f"https://github.com/MB-PieSec/{product}/releases/download/"
                f"v{version}/{slug}-{version}-1.x86_64.rpm",
                f"https://github.com/MB-PieSec/{product}/releases/download/"
                f"v{version}/{slug}-{version}-1-x86_64.pkg.tar.zst",
            ):
                if pkg_url not in html_text:
                    errors.append(f"landing page does not link published Linux package: {pkg_url}")

            text = re.sub(r"\s+", " ",
                          re.sub(r"<[^>]+>", " ", strip_code(html_text)))
            for phrase in ("Not a VPN", "Not an IP spoofer",
                           "Not anonymity software", "No telemetry"):
                if phrase not in text:
                    errors.append(f"missing honesty copy: {phrase}")
            for claim in (
                "zero leaks", "encrypted tunnel", "always armed",
                "military-grade", "anonymous browsing", "undetectable",
                "100% secure", "supercharge", "seamless", "revolutionary",
                "game-changing", "leak-free",
            ):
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
            if "Donate TRX / BNB" not in text:
                errors.append("landing donate link missing")
            if "Starts disarmed. You pick the endpoints." not in text:
                errors.append("hero setup note missing")
            if "Honest limits" not in text:
                errors.append("Honest limits link missing near top")

            docs_dir = out / "docs"
            actual_slugs = {p.stem for p in docs_dir.glob("*.html")}
            if actual_slugs != EXPECTED_DOC_SLUGS:
                errors.append(
                    "docs page set mismatch: missing="
                    f"{sorted(EXPECTED_DOC_SLUGS - actual_slugs)} "
                    f"extra={sorted(actual_slugs - EXPECTED_DOC_SLUGS)}"
                )
            for excluded in EXCLUDED_DOC_SLUGS:
                if (docs_dir / f"{excluded}.html").exists():
                    errors.append(f"internal doc was published: {excluded}")

            for page in sorted(docs_dir.glob("*.html")):
                page_html = page.read_text()
                if re.search(r"@[A-Z][A-Z0-9_]+@", page_html):
                    errors.append(f"{page.name}: unresolved placeholder")
                if "http://" in page_html:
                    errors.append(f"{page.name}: insecure http:// URL")
                if "default-src 'self'" not in page_html or \
                        "connect-src 'none'" not in page_html:
                    errors.append(f"{page.name}: restrictive CSP missing")
                if page_html.count("<h1 ") != 1:
                    errors.append(f"{page.name}: expected exactly one h1")
                if not re.search(
                    rf'href="{re.escape(page.name)}\?v=[0-9a-f]{{12}}" aria-current="page"',
                    page_html,
                ):
                    errors.append(f"{page.name}: missing active sidebar link")
                clean = strip_code(page_html)
                for pattern in (
                    r'<link[^>]+href="https?://', r'<script[^>]+src="https?://',
                    r'<img[^>]+src="https?://', r'@import\s+url\(',
                    r"url\(\s*[\"']?https?://",
                ):
                    if re.search(pattern, clean, re.I):
                        errors.append(f"{page.name}: loads a remote resource")
                if re.search(r"\son[a-z]+\s*=", clean, re.I):
                    errors.append(f"{page.name}: inline event handler")
                if re.search(r"<script[^>]*>[^<]+</script>", clean, re.I):
                    errors.append(f"{page.name}: inline script")

            cache = {}
            for page in sorted([html_path, *docs_dir.glob("*.html")]):
                if page.is_file():
                    check_links(page, errors, cache)

            index_doc = (docs_dir / "index.html").read_text()
            for needle in (
                "What it does", "CLI quick reference", 'href="recovery.html?v=',
                'href="windows-install.html?v=',
                'docs-group-title">Protection</p>',
                'docs-subgroup-title">Network</p>',
                'src="../assets/icon.svg"', 'src="../assets/screenshots/rules-dark.png"',
                f'href="https://github.com/MB-PieSec/{product}/blob/main/docs/UI_TESTS.md"',
            ):
                if needle not in index_doc:
                    errors.append(f"docs index missing: {needle}")
            if "badge.svg" in index_doc:
                errors.append("docs index kept remote CI badge image")
            for slug_name, phrase in (
                ("recovery", f"{slug}ctl disarm"),
                ("threat-model", "What it does NOT protect against"),
                ("windows", "Windows build"),
                ("windows-install", "Windows installation and first run"),
                ("windows-vm", "Windows VM acceptance checklist"),
                ("error-catalog", "Daemon error catalog"),
                ("extension", "WebRTC policy"),
            ):
                if phrase not in (docs_dir / f"{slug_name}.html").read_text():
                    errors.append(f"docs/{slug_name}.html missing expected content")
            check_css_assets(out, errors)

    if errors:
        for error in errors:
            print("FAIL:", error)
        print(f"site: {len(errors)} check(s) failed")
        return 1
    print("site: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
