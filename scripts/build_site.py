#!/usr/bin/env python3
"""Build the static landing page from site/ into an output directory.

Product name, slug, version and license come from CMakeLists.txt so the page
contains no hardcoded product literals. No third-party build tools needed.

Usage: scripts/build_site.py [output-dir]   (default: build/site)
"""
import pathlib
import re
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def cmake_value(text, pattern, label):
    match = re.search(pattern, text, re.M)
    if not match:
        raise SystemExit(f"build_site: cannot read {label} from CMakeLists.txt")
    return match.group(1)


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
    replacements = {
        "@MW_PRODUCT_NAME@": product,
        "@MW_PRODUCT_SLUG@": slug,
        "@PROJECT_VERSION@": version,
        "@MW_PACKAGE_LICENSE@": license_id,
    }

    html = (ROOT / "site" / "index.html.in").read_text()
    for key, value in replacements.items():
        html = html.replace(key, value)
    leftover = re.search(r"@[A-Z][A-Z0-9_]+@", html)
    if leftover:
        raise SystemExit(f"build_site: unresolved placeholder {leftover.group(0)}")
    (out / "index.html").write_text(html)

    logo = (ROOT / "packaging" / "desktop" / "logo-mark-light.svg.in").read_text()
    logo = logo.replace("@MW_PRODUCT_NAME@", product)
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
    print(out)


if __name__ == "__main__":
    main()
