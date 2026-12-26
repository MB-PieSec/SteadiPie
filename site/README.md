# Landing page

Static, single-page site for the project. No framework, no external fonts,
scripts, analytics or network requests at runtime.

## Build

Product name, slug, version and license come from `CMakeLists.txt`; the HTML
source is `site/index.html.in`. Generate the deployable folder:

    python3 scripts/build_site.py build/site

Preview it:

    python3 -m http.server -d build/site 8000

Open `http://localhost:8000`. The output in `build/site/` contains only local
assets (self-hosted Inter and Geist Mono, screenshots, logo, CSS and JS).

## Tests

    python3 tests/test_site.py

The check covers template placeholders, local asset references, release links
for all three packages, checksum link, restrictive CSP, honesty copy and
forbidden claims.

## Deploy

In repository Settings → Pages, set the source to **GitHub Actions**. The
`Pages` workflow builds `build/site` with `scripts/build_site.py` on pushes to
`main` and deploys it. No custom domain is configured; add one only if the
domain is owned.
