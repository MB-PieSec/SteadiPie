# Landing page and docs

Static single-page landing site plus hosted documentation for the project. No
framework, no external fonts, scripts, analytics or network requests at
runtime.

## Build

Product name, slug, version and license come from `CMakeLists.txt`; templates
live in `site/`. Generate the deployable folder:

    python3 scripts/build_site.py build/site

This writes `build/site/index.html`, `build/site/docs/*.html`, local fonts,
screenshots and static assets. Public docs are rendered from `README.md`,
`CHANGELOG.md`, `SECURITY.md`, `extension/README.md` and selected `docs/*.md`
files by `scripts/site_markdown.py`. Edit the Markdown files; do not edit
generated HTML.
Internal engineering history (`BUG_INDEX`, `PROGRESS`, `SOAK`, `UI_TESTS`,
`BEHAVIOR_BASELINE`) is intentionally excluded.

Preview it:

    python3 -m http.server -d build/site 8000

Open `http://localhost:8000`. The output in `build/site/` contains only local
assets (self-hosted Inter and Geist Mono, screenshots, logo, CSS and JS).

## Tests

    python3 tests/test_site.py

The check covers template placeholders, local asset references, docs pages,
internal links and anchors, the tracked Windows 0.4.4 ZIP name/SHA-256,
published Windows setup/ZIP and Debian/RPM/Arch release and SHA256SUMS links,
honest unsigned/preview notes, restrictive CSP, honesty copy and forbidden
claims.

## Deploy

In repository Settings → Pages, set the source to **GitHub Actions**. The
`Pages` workflow builds `build/site` with `scripts/build_site.py` on pushes to
`main` and deploys it. No custom domain is configured; add one only if the
domain is owned.
