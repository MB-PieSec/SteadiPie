#!/usr/bin/env python3
"""Build the static landing page and hosted docs into an output directory.

Product name, slug, version and license come from CMakeLists.txt so the site
contains no hardcoded product literals. No third-party build tools needed.

Usage: scripts/build_site.py [output-dir]   (default: build/site)
"""
import hashlib
import html
import pathlib
import posixpath
import re
import shutil
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]


def asset_version(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
from site_markdown import MarkdownRenderer  # noqa: E402

# (source Markdown, output slug, sidebar label, sidebar group, sidebar subgroup)
DOC_PAGES = [
    ("README.md", "index", "Overview", "Start here", "First steps"),
    ("docs/INSTALL_TEST.md", "install-test", "Install and acceptance test", "Start here", "First steps"),
    ("docs/SETTINGS_MATRIX.md", "settings-matrix", "Settings matrix", "Start here", "First steps"),
    ("docs/RECOVERY.md", "recovery", "Recovery guide", "Start here", "Help and policy"),
    ("docs/THREAT_MODEL.md", "threat-model", "Threat model", "Start here", "Help and policy"),
    ("SECURITY.md", "security", "Security policy", "Start here", "Help and policy"),
    ("CHANGELOG.md", "changelog", "Changelog", "Start here", "Help and policy"),
    ("docs/FIREWALL.md", "firewall", "Firewall", "Protection", "Network"),
    ("docs/DNS.md", "dns", "DNS", "Protection", "Network"),
    ("docs/IP_ENDPOINTS.md", "ip-endpoints", "IP-check endpoints", "Protection", "Network"),
    ("docs/GEO.md", "geo", "Geo lookup", "Protection", "Network"),
    ("docs/REPUTATION.md", "reputation", "IP reputation", "Protection", "Network"),
    ("docs/LEAKCHECK.md", "leakcheck", "Leak self-test", "Protection", "Identity, apps and browser"),
    ("docs/LAUNCHER.md", "launcher", "Per-app launcher", "Protection", "Identity, apps and browser"),
    ("docs/BROWSER.md", "browser", "Browser modes", "Protection", "Identity, apps and browser"),
    ("extension/README.md", "extension", "Browser extension", "Protection", "Identity, apps and browser"),
    ("docs/NATIVE_HOST.md", "native-host", "Native messaging host", "Protection", "Identity, apps and browser"),
    ("docs/HOTKEY.md", "hotkey", "Panic hotkey", "Protection", "Identity, apps and browser"),
    ("docs/SHUTDOWN.md", "shutdown", "Shutdown and crash", "Protection", "Identity, apps and browser"),
    ("docs/IPC_PROTOCOL.md", "ipc-protocol", "IPC protocol", "Reference", "Architecture and trust"),
    ("docs/PRIVILEGES.md", "privileges", "Privileges", "Reference", "Architecture and trust"),
    ("docs/DURABILITY.md", "durability", "Durability", "Reference", "Architecture and trust"),
    ("docs/UI_CONNECTION.md", "ui-connection", "UI connection", "Reference", "Architecture and trust"),
    ("docs/DIAGNOSTICS.md", "diagnostics", "Diagnostics", "Reference", "Diagnostics and testing"),
    ("docs/ERROR_CATALOG.md", "error-catalog", "Error catalog", "Reference", "Diagnostics and testing"),
    ("docs/PERFORMANCE.md", "performance", "Performance", "Reference", "Diagnostics and testing"),
    ("docs/LEFTOVER_CLEANUP.md", "leftover-cleanup", "Old-name cleanup", "Reference", "Project and maintenance"),
    ("docs/WINDOWS.md", "windows", "Windows build", "Reference", "Windows preview"),
    ("docs/WINDOWS_INSTALL.md", "windows-install", "Windows installation", "Reference", "Windows preview"),
    ("docs/WINDOWS_VM.md", "windows-vm", "Windows VM acceptance", "Reference", "Windows preview"),
]


def docs_version():
    digest = hashlib.sha256()
    for rel, *_ in DOC_PAGES:
        digest.update(rel.encode())
        digest.update((ROOT / rel).read_bytes())
    for rel in ("site/docs_page.html.in", "site/docs.css"):
        digest.update((ROOT / rel).read_bytes())
    return digest.hexdigest()[:12]


def cmake_value(text, pattern, label):
    match = re.search(pattern, text, re.M)
    if not match:
        raise SystemExit(f"build_site: cannot read {label} from CMakeLists.txt")
    return match.group(1)


def make_resolver(entry_path, out, product, doc_ver):
    """Return a link/image resolver and asset copier for one docs page."""
    entry_dir = posixpath.dirname(entry_path)
    docs_by_path = {p: (slug, label) for p, slug, label, _, _ in DOC_PAGES}
    repo_base = f"https://github.com/MB-PieSec/{product}"

    image_suffixes = (".png", ".svg", ".jpg", ".jpeg", ".webp", ".gif")

    def copy_image(rel_path):
        if not rel_path.lower().endswith(image_suffixes):
            return None
        if rel_path == "packaging/desktop/icon.svg":
            target = pathlib.Path("icon.svg")
        elif rel_path.startswith("docs/screenshots/"):
            target = pathlib.Path("screenshots") / pathlib.Path(rel_path).name
        else:
            return None
        dest = out / "assets" / target
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel_path, dest)
        return "../assets/" + target.as_posix()

    def resolve(target, is_image=False):
        target = (target or "").strip()
        if not target:
            return None
        if target.startswith("#"):
            return target
        lower = target.lower()
        if lower.startswith(("javascript:", "data:", "vbscript:")):
            return None
        if target.startswith(("http://", "https://", "mailto:")):
            return None if is_image else target
        if target.startswith("//"):
            return None
        raw_path, _, frag = target.partition("#")
        raw_path = raw_path.split("?", 1)[0]
        decoded = urllib.parse.unquote(raw_path)
        candidates = []
        if entry_dir:
            candidates.append(posixpath.normpath(posixpath.join(entry_dir, decoded)))
        candidates.append(posixpath.normpath(decoded))
        for rel in candidates:
            if rel.startswith(".."):
                continue
            if rel in docs_by_path:
                if is_image:
                    return None
                slug, _ = docs_by_path[rel]
                return f"{slug}.html?v={doc_ver}" + (f"#{frag}" if frag else "")
            full = ROOT / rel
            if full.is_file():
                if rel.lower().endswith(image_suffixes):
                    asset = copy_image(rel)
                    if asset:
                        return asset
                if is_image:
                    return None
                return f"{repo_base}/blob/main/{rel}" + (f"#{frag}" if frag else "")
            if full.is_dir():
                if is_image:
                    return None
                return f"{repo_base}/tree/main/{rel}" + (f"#{frag}" if frag else "")
        return None

    return resolve


def sidebar_html(active_slug, doc_ver):
    groups = {}
    for _, slug, label, group, subgroup in DOC_PAGES:
        subs = groups.setdefault(group, {})
        subs.setdefault(subgroup, []).append((slug, label))
    parts = []
    for group, subgroups in groups.items():
        blocks = []
        for subgroup, pages in subgroups.items():
            links = []
            for slug, label in pages:
                current = ' aria-current="page"' if slug == active_slug else ""
                links.append(
                    f'<a href="{slug}.html?v={doc_ver}"{current}>{html.escape(label)}</a>'
                )
            blocks.append(
                '<div class="docs-subgroup">'
                f'<p class="docs-subgroup-title">{html.escape(subgroup)}</p>'
                + "".join(links)
                + "</div>"
            )
        parts.append(
            f'<section class="docs-group" aria-label="{html.escape(group, quote=True)}">'
            f'<p class="docs-group-title">{html.escape(group)}</p>'
            + "".join(blocks)
            + "</section>"
        )
    return "".join(parts)


def breadcrumb_html(entry, doc_ver):
    _, slug, label, _, _ = entry
    sep = '<span aria-hidden="true">/</span>'
    if slug == "index":
        return f'<a href="../index.html">Home</a>{sep}<span aria-current="page">Docs</span>'
    return (
        f'<a href="../index.html">Home</a>{sep}<a href="index.html?v={doc_ver}">Docs</a>{sep}'
        f'<span aria-current="page">{html.escape(label)}</span>'
    )


def pager_html(index, doc_ver):
    prev_entry = DOC_PAGES[index - 1] if index > 0 else None
    next_entry = DOC_PAGES[index + 1] if index + 1 < len(DOC_PAGES) else None
    parts = []
    if prev_entry:
        parts.append(
            f'<a class="prev" href="{prev_entry[1]}.html?v={doc_ver}"><span>Previous</span>'
            f"<strong>{html.escape(prev_entry[2])}</strong></a>"
        )
    if next_entry:
        parts.append(
            f'<a class="next" href="{next_entry[1]}.html?v={doc_ver}"><span>Next</span>'
            f"<strong>{html.escape(next_entry[2])}</strong></a>"
        )
    if not parts:
        return ""
    return (
        '<nav class="docs-pager" aria-label="Documentation pages">'
        + "".join(parts)
        + "</nav>"
    )


def first_paragraph(body):
    match = re.search(r"<p(?:\s[^>]*)?>(.*?)</p>", body, re.S)
    if not match:
        return ""
    text = html.unescape(re.sub(r"<[^>]+>", " ", match.group(1)))
    return re.sub(r"\s+", " ", text).strip()


PLACEHOLDER_RE = re.compile(r"@[A-Z][A-Z0-9_]+@")


def substitute_placeholders(text, fields):
    return PLACEHOLDER_RE.sub(
        lambda match: fields.get(match.group(0), match.group(0)), text)


def build_docs(out, product, version, license_id, replacements, doc_ver):
    template = (ROOT / "site" / "docs_page.html.in").read_text()
    docs_out = out / "docs"
    shutil.rmtree(docs_out, ignore_errors=True)
    shutil.rmtree(out / "assets" / "screenshots", ignore_errors=True)
    docs_out.mkdir(parents=True)
    shutil.copyfile(ROOT / "site" / "docs.css", docs_out / "docs.css")

    for index, entry in enumerate(DOC_PAGES):
        rel_path, slug, nav, _, _ = entry
        source = ROOT / rel_path
        if not source.is_file():
            raise SystemExit(f"build_site: missing docs source {rel_path}")
        renderer = MarkdownRenderer(make_resolver(rel_path, out, product, doc_ver))
        body, headings = renderer.render(source.read_text())
        title = (
            f"{product} documentation"
            if slug == "index"
            else f"{nav} — {product} docs"
        )
        desc = first_paragraph(body) or f"{product} {version} Beta documentation."
        if len(desc) > 160:
            desc = desc[:157].rsplit(" ", 1)[0] + "…"

        fields = {
            **replacements,
            "@DOC_TITLE@": html.escape(title, quote=True),
            "@DOC_DESCRIPTION@": html.escape(desc, quote=True),
            "@DOC_SIDEBAR@": sidebar_html(slug, doc_ver),
            "@DOC_BREADCRUMB@": breadcrumb_html(entry, doc_ver),
            "@DOC_PAGER@": pager_html(index, doc_ver),
            "@DOC_CONTENT@": body,
        }
        page = substitute_placeholders(template, fields)
        page = page.replace('href="index.html"', f'href="index.html?v={doc_ver}"')
        page = page.replace(
            'href="../styles.css"',
            f'href="../styles.css?v={asset_version(ROOT / "site" / "styles.css")}"')
        page = page.replace(
            'href="docs.css"',
            f'href="docs.css?v={asset_version(ROOT / "site" / "docs.css")}"')
        page = page.replace(
            'src="../site.js"',
            f'src="../site.js?v={asset_version(ROOT / "site" / "site.js")}"')
        leftover = PLACEHOLDER_RE.search(page)
        if leftover:
            raise SystemExit(f"build_site: unresolved docs placeholder {leftover.group(0)} in {rel_path}")
        (docs_out / f"{slug}.html").write_text(page)


def main():
    if len(sys.argv) > 2:
        raise SystemExit("usage: scripts/build_site.py [output-dir]")
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) == 2 else ROOT / "build" / "site"
    out.mkdir(parents=True, exist_ok=True)

    cmake = (ROOT / "CMakeLists.txt").read_text()
    product = cmake_value(cmake, r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', "product name")
    slug = cmake_value(cmake, r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', "product slug")
    version = cmake_value(cmake, r"^project\([^)]*\bVERSION\s+([0-9.]+)", "version")
    license_id = cmake_value(
        cmake, r'^set\(MW_PACKAGE_LICENSE "([^"]+)"', "package license")
    release_file = ROOT / "packaging" / "windows" / "release.sha256"
    if not release_file.is_file():
        raise SystemExit("build_site: missing packaging/windows/release.sha256")
    release_match = re.match(
        r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+-[0-9.]+-windows-x64\.zip)\s*$",
        release_file.read_text(), re.M)
    if not release_match:
        raise SystemExit("build_site: malformed packaging/windows/release.sha256")
    windows_zip = release_match.group(2)
    if windows_zip != f"{product}-{version}-windows-x64.zip":
        raise SystemExit(
            f"build_site: release.sha256 is for {windows_zip}, expected "
            f"{product}-{version}-windows-x64.zip")
    windows_setup = f"{product}-{version}-windows-x64-setup.exe"
    replacements = {
        "@MW_PRODUCT_NAME@": product,
        "@MW_PRODUCT_SLUG@": slug,
        "@PROJECT_VERSION@": version,
        "@MW_PACKAGE_LICENSE@": license_id,
        "@WINDOWS_ZIP_FILE@": windows_zip,
        "@WINDOWS_ZIP_SHA256@": release_match.group(1),
        "@WINDOWS_SETUP_FILE@": windows_setup,
    }

    doc_ver = docs_version()
    html_text = substitute_placeholders(
        (ROOT / "site" / "index.html.in").read_text(), replacements)
    leftover = PLACEHOLDER_RE.search(html_text)
    if leftover:
        raise SystemExit(f"build_site: unresolved placeholder {leftover.group(0)}")
    html_text = html_text.replace(
        'href="styles.css"',
        f'href="styles.css?v={asset_version(ROOT / "site" / "styles.css")}"')
    html_text = html_text.replace(
        'src="site.js"',
        f'src="site.js?v={asset_version(ROOT / "site" / "site.js")}"')
    html_text = re.sub(
        r'href="(docs/[a-z0-9-]+\.html)(#[^"]*)?"',
        lambda m: f'href="{m.group(1)}?v={doc_ver}{m.group(2) or ""}"',
        html_text)
    (out / "index.html").write_text(html_text)

    logo = (ROOT / "packaging" / "desktop" / "logo-mark-light.svg.in").read_text()
    logo = substitute_placeholders(logo, {"@MW_PRODUCT_NAME@": product})
    assets = out / "assets"
    assets.mkdir(exist_ok=True)
    (assets / "logo-mark.svg").write_text(logo)
    shutil.copyfile(ROOT / "packaging" / "desktop" / "icon.svg",
                    assets / "icon.svg")
    shutil.copyfile(ROOT / "docs" / "screenshots" /
                    "dashboard-protected-dark.png",
                    assets / "dashboard-protected-dark.png")

    shutil.copyfile(ROOT / "site" / "styles.css", out / "styles.css")
    shutil.copyfile(ROOT / "site" / "site.js", out / "site.js")
    shutil.copytree(ROOT / "site" / "fonts", out / "fonts",
                    dirs_exist_ok=True)
    (out / ".nojekyll").write_text("")
    build_docs(out, product, version, license_id, replacements, doc_ver)
    print(out)


if __name__ == "__main__":
    main()
