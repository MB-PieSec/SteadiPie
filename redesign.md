# redesign.md — SteadiPie UI redesign roadmap

| Field | Value |
| --- | --- |
| Product | SteadiPie |
| Version | 0.2.0 (Linux test-phase candidate) |
| Product owner | MB-PieSec |
| Repository | https://github.com/MB-PieSec/SteadiPie |
| Design method credit | Adapted from [unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky ([@heydamir](https://x.com/heydamir)), CC BY 4.0 |

Companion to `DESIGN.md` and `AGENTS.md`. `AGENTS.md` wins on process. `DESIGN.md` wins on any visual rule conflict. This file sequences the pending visual polish work so SteadiPie ships as a polished product.

`R1`–`R9` are already implemented and confirmed. The `RD` tasks below are **new** tasks and must be added to `docs/PROGRESS.md` as `pending` when the owner approves this roadmap. During `TestPhase.md`, completion reports go to `bugReports.md`, not `reports.md`. One task at a time: implement, verify, append the report, wait for owner confirmation, then commit that task.

---

## Context and audit

Reviewed the 200 demo-state renders in `FinalScreenshots/` and the 97 live captures in `FinalScreenshots/live/` (2026-12-24) against `DESIGN.md` and the unslop review method.

SteadiPie is **light slop**, not heavy slop. It already uses a deliberate graphite palette, Lucide icons, sentence-case labels, a 4px spacing scale, quiet cards, loading/error states and accessibility tests. The problems are hierarchy and consistency, not a wholesale visual reset.

What the audit found:

1. **Kill switch is one oversized card.** Arming, startup, clean-stop blocking, expected IP, LAN/IPv6 exceptions, interface switches, auto-resume, VPN pins and the panic helper all sit inside one `cui_card` (`src/ui/page_settings.c`). It reads as a wall of controls and needs a long scroll. Network already has four separate cards; DNS, Appearance, Timezone and Reconnect are each one coherent card.
2. **Hints are flat and warning color is overused.** Informative behavior notes and genuine protection-weakening warnings share the same plain-text treatment. Failures already use `cui_alert` where appropriate. `DESIGN.md` §6.4 asks for warning-toned hints on weakening options, not a wall of alerts.
3. **Settings typography has weak hierarchy.** Page title, card titles, control labels and helper text are too close in treatment inside cards. `DESIGN.md` §3.3 asks for at most three text sizes on a screen.
4. **Sidebar footer is unfinished and clips at 900x600.** The active row already uses the gliding surface highlight. The status/footer area has no boundary and at 900x600 the bottom status line is cut off and the version can disappear. Pinned CUI `cui_nav_item` has no icon-color option; do not plan a selected-icon accent.
5. **Empty/loading/error treatments vary.** Profiles, Rules and Apps use `cui_empty_state`. Leak test uses a plain card because it auto-runs on open. Event log, Site history, Health and unsaved/error states follow different patterns and need a consistency audit.
6. **A little generic decoration remains.** The dashboard's bright status hero and the gradient wordmark are deliberate brand/status signatures from `DESIGN.md` §4. Keep them; do not add more gradients, glows, colored shadows or decorative imagery to settings and chrome. Settings should stay quiet so status and truth readouts stay meaningful.

The demo baseline lacks a Health state (covered by `FinalScreenshots/live/health-*` and `min-health.png`). Use both screenshot sets for review.

---

## Direction

Derived from the product, not a trend; use this to settle every visual choice in the RD tasks.

- **Product:** A Linux desktop daemon and native window that keeps a user's network identity consistent and leak-free around the VPN or connection they already use.
- **Character:** calm, exact, watchful.
- **World:** a night-shift network instrument bench: graphite and ink neutrals, hairline surfaces, compact Lucide icons, one clear signal at a time.
- **Moments:** the live protection status hero (Protected / Paused / Blocked / Inactive) and the daemon-verified truth readouts (Firewall Rules, DNS takeover, Leak test, Health) may carry rich semantic color. Everything around them is quiet chrome.
- **Signature:** the live status indicator paired with verified/truth labels (for example `Firewall Rules: Verified`) and the restrained brand wordmark. All state comes from the daemon; never decorate an unconfirmed state.

Keep the existing `DESIGN.md` §4 brand wordmark and semantic status hero gradient/beam. They are the one bright moment per screen, not permission to add gradients or glows elsewhere. Use the existing CUI typeface: no new fonts or dependencies. No generated images are needed for this dashboard/settings app; icons and CUI components carry the visual language.

---

## Rules for every RD task

- Restyle only: no behavior, ordering, validation, IPC, persistence or security wording changes.
- Use existing CUI components and theme tokens. No raw colors, no new components, no custom drawing, no invented CUI APIs. Read the pinned CUI headers/docs before choosing a component or option.
- Keep `DESIGN.md` §11/§13 constraints: no new dependencies, fonts or unused decoration; no changes mixed with parent feature tasks.
- Keep the 4px spacing scale and `palette.h` constants; use `MW_UI_SPACE_*` and theme radius values.
- Do not add color gradients, gradient text, glows or colored shadows outside the existing `DESIGN.md` §4 brand/status moments.
- Keep the single strings table and existing wording. If a task proposes copy changes, get owner approval first and preserve security/risk meaning.
- Each task updates any affected UI tests and screenshots, runs `git diff --check` and the relevant tests, appends a completion report to `bugReports.md`, and waits for owner confirmation before commit.
- Visual verification: screenshots at 1280x800 and 900x600 in dark and light, through `scripts/ui_shots.sh` / `FinalScreenshots/live/` as appropriate. Check contrast (`palette_ui`), keyboard/focus order (`shell_ui`), reduced motion and the software renderer (`DESIGN.md` §9). Update `docs/screenshots/` and `docs/screenshots/SHA256SUMS` before the screenshot test is expected to pass.
- Keep each task small and reviewable; split it if it grows beyond the one task scope.

---

## Roadmap

### RD1 — Kill switch card grouping and spacing

**Scope:** `src/ui/page_settings.c` (`kill_switch_tab`) and its helpers only.

- Replace the single outer Kill switch card with four sibling cards, in the existing control order:
  1. **Arming:** Arm kill switch, Arm the kill switch at startup (+ hint), Block traffic after a clean stop (+ hint), Expected IP (+ hint).
  2. **Network exceptions:** Allow LAN traffic (+ hint), Allow IPv6 through tunnel names (+ hint).
  3. **Protected interfaces:** interface switches + the exemption hint.
  4. **Recovery and emergency:** Auto-resume seconds (+ hint), Pinned VPN endpoints 1–4, Global panic shortcut helper.
- Use card padding `MW_UI_SPACE_4`, inner gaps `MW_UI_SPACE_2`/`MW_UI_SPACE_3`, and `MW_UI_SPACE_5` between sibling cards. Use theme radius and border; no nested cards.
- Keep one dirty-gated Apply at the bottom of the tab and `Unsaved changes` feedback exactly as today.
- **Acceptance:** Kill switch has four clear bordered groups; control order, widget behavior, Tab order and validation are unchanged; no double borders; dark/light at 1280x800 and 900x600 reviewed; no clipped controls at minimum size.

### RD2 — Hint hierarchy and selective warning treatment

**Scope:** Settings hint/note rendering in `src/ui/page_settings.c` (Kill switch, DNS and shared `note()` helper).

- Separate informative behavior notes from protection-weakening warnings:
  - **Warning-semantic:** Allow LAN traffic, Allow IPv6 through tunnel names, and DNS takeover when off. Keep the existing warning tone and wording; add a small existing CUI warning icon/label treatment if the pinned CUI API supports it without custom drawing.
  - **Neutral/muted:** Off-by-default and behavior explainers (arm at startup, block after clean stop, expected IP, auto-resume, theme, etc.) are muted body/helper text, not warning color.
- Do not convert routine hints into full `cui_alert` cards. `cui_alert` stays reserved for unavailable/error/failure/save notices already using it, so warnings keep meaning.
- Preserve exact wording and strings unless the owner approves a copy change.
- **Acceptance:** Informative notes read quietly; only genuine weakening options use warning color/icon; error alerts remain distinct; no new full-width alert boxes on normal forms; dark/light, both sizes; contrast passes.

### RD3 — Settings typography pass

**Scope:** Settings content typography (`src/ui/page_settings.c` and shared helpers), using existing CUI fonts only.

- Establish a clear three-level content hierarchy per tab:
  - Page title (`Settings`) at the existing main heading size.
  - Card titles at the existing section heading size.
  - Control labels and helper text share the body size, separated by weight/color roles (control label primary/medium, helper secondary/muted, warning hint warning).
- Audit Kill switch, DNS and Network first, then apply the same rules to the remaining tabs in RD4.
- No new fonts, no custom text drawing, no changes to CUI control internals that require unsupported styles.
- **Acceptance:** No more than three content text sizes on any Settings tab; control labels are visibly distinct from helper text; no truncation at 900x600; dark/light screenshots reviewed; existing UI tests updated only if a real label treatment test changes.

### RD4 — Remaining Settings tabs consistency

**Scope:** DNS, Network, Appearance, Timezone and Reconnect tabs in `src/ui/page_settings.c`.

- Apply the RD1–RD3 conventions: card boundaries, heading level, helper/warning tone, spacing and Apply row placement.
- Keep Network's existing four cards (IP checks, Location source, IP reputation, Interfaces) and improve spacing/hierarchy only; do not restructure it for the sake of more cards.
- Keep DNS, Appearance, Timezone and Reconnect as single coherent cards unless a clear logical split exists; do not split a small tab into 3–4 cards artificially.
- Keep the stored-config path line muted below the cards.
- **Acceptance:** All six Settings tabs feel like one system; consistent card padding/gaps, heading levels, hint tones and primary Apply placement; no behavior/order/validation changes; dark/light, both sizes; no horizontal clipping.

### RD5 — Sidebar footer treatment and 900x600 fit

**Scope:** `src/ui/shell.c` sidebar only.

- Fix the 900x600 minimum height: all navigation items, section labels, connection badge, last-updated line and version must remain fully visible without clipping. Adjust sidebar spacing within the 4px scale; keep the existing page registry and keyboard focus order.
- Give the footer a clear boundary with a hairline divider and/or quiet raised footer surface using existing CUI tokens/components. Keep connection badge, retry/updated text and version readable in both themes.
- Keep the current gliding selected-row surface highlight. Do **not** add a selected icon accent: pinned CUI has no icon-color option, custom drawing is forbidden, and unslop's icon rule keeps icons in the text role color.
- **Acceptance:** sidebar shows every item and the full footer/version at 900x600 and 1280x800 in dark/light; no new nav behavior or keyboard-order regression; `shell_ui`/`palette_ui` pass; screenshots reviewed.

### RD6 — Empty, loading and error state consistency plus final polish

**Scope:** shared state presentation across Pages, with small edits in the relevant page modules (`page_profiles.c`, `page_rules.c`, `page_apps.c`, `page_eventlog.c`, `page_history.c`, `page_leak.c`, `page_health.c`) and final verification.

- Compare empty states side by side: Profiles, Rules, Apps, Event log, Site history unlocked-empty, Leak test, Health no-result.
- Use `cui_empty_state` consistently for true empty lists/states, with the same muted icon treatment, one-line helpful description and action-button pattern where an action is useful. Do not add duplicate actions if the header already offers the same action unless switching is explicitly justified; no behavior change.
- Do not force Leak test's auto-run transient state into an empty illustration: it should show its result or an explicit loading/error state. Keep `cui_alert` for unreachable/error states and consistent inline feedback for unsaved/invalid forms.
- Audit copy consistency for short state strings; wording changes require owner approval and the single strings table.
- Run the final full screenshot pass (`scripts/ui_shots.sh`) and refresh `docs/screenshots/` + `SHA256SUMS`; verify `FinalScreenshots/live/` critical states if needed. Run full Debug CTest and GCC ASan after the last code change.
- **Acceptance:** all empty/loading/error/unsaved states are visually consistent; every page is reviewed at 1280x800 and 900x600 in dark/light; no clipped footer/text/controls; reduced motion and software renderer verified; contrast and focus tests pass; full tests pass; no behavior/security wording change without approval.

---

## Recommended order

1. **RD5** — smallest, isolated shell fix; fixes visible minimum-size clipping first.
2. **RD1** — biggest Settings win; split the Kill switch monolith.
3. **RD2** — calm the hint hierarchy while the Kill switch structure is fresh.
4. **RD3** — apply the typography system after grouping is stable.
5. **RD4** — bring the other five Settings tabs into line.
6. **RD6** — app-wide state consistency and final screenshot/test polish.

Owner decides the final order. Do not merge RD tasks into the already-confirmed R1–R9 records.

---

## Definition of done — polished product bar

- The sidebar is intact and legible at 900x600: all nav items, status, updated line and version visible.
- Kill switch is grouped into clear cards; every Settings tab has consistent surfaces, spacing, hierarchy, hints and one Apply action.
- Informative notes are quiet; warning color is reserved for real risk; errors remain distinct alerts.
- Empty, loading, error and unsaved states look like one product across every page.
- Brand wordmark and semantic status hero remain the deliberate bright moments; no new gradients/glows/decorative imagery.
- Keyboard navigation, focus visibility, contrast (WCAG AA), reduced motion and software renderer all pass.
- No behavior, IPC, validation, security wording or dependency changes.
- Updated screenshots in `docs/screenshots/` and hashes; final owner screenshots reviewed.
- Full CTest and GCC ASan green; completion reports recorded; RD tasks confirmed one at a time.

---

## Explicitly not in scope

- Adding a selected-nav icon accent (CUI API lacks it; custom drawing is forbidden).
- Blanket-converting risk hints into `cui_alert` cards (conflicts with `DESIGN.md` §6.4 and weakens real alerts).
- New fonts, generated images, decorative hero visuals or new gradients/glows outside `DESIGN.md` §4.
- Using unslop's web/Playwright/HTML story-video scripts or installing it as a plugin/dependency in this C project. Its review method and token principles are adapted here with credit only.
- Changing product behavior, IPC, validation, security/risk meaning, product name or release version.

---

Links: [SteadiPie repository](https://github.com/MB-PieSec/SteadiPie) · [unslop by heydamir](https://github.com/heydamir/unslop) (CC BY 4.0)
