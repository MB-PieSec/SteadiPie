# Browser modes (Tier 3)

Three ways to run a browser under a profile; they combine:

```
steadipie-run [--browser firefox|chromium] [--browser-root PATH] <profile> -- [extra browser args...]
```

| Mode | What it does | Task |
|---|---|---|
| Extension | [WebRTC](https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API) policy, [geolocation](https://developer.mozilla.org/en-US/docs/Web/API/Geolocation_API)/timezone/locale overrides, hostname reporting + interstitial, via the [native host](NATIVE_HOST.md) | M10.1–M10.4 |
| Hardened profile | Dedicated per-profile browser directory with preset prefs/flags, launched through the [Tier 2 launcher](LAUNCHER.md) (profile `TZ`/`LANG`, cgroup group, optional netns) | M10.5 |
| Both | Hardened launch with the extension loaded in that profile | your choice |

The extension's toolbar popup (`popup.html`) has three read-only tabs. Main
shows the daemon state, browser protection mode, live WebRTC policy state and
current identity (location, public IP, matching profile). Sites shows the
read-only rule list and any pending site-mismatch warning. Details shows
connection, location, timezone/locale, WebRTC, overridden APIs, daemon
version, last contact and activity counters. Mode, profiles and rules stay in
the desktop app's Browser/Library screens. The popup adds no permissions and
uses the extended `browser-status` reply plus the read-only `rules` command;
the toolbar badge stays quiet while active and shows `OFF` or `!` when
protection is off or the daemon is unreachable.

## Hardened profile launch (M10.5)

```
steadipie-run --browser firefox berlin
steadipie-run --browser chromium berlin -- --new-window https://example.com
```

- Dedicated directory `$XDG_DATA_HOME/<slug>/browsers/<profile>/<kind>/`
  (fallback `~/.local/share/...`, override with `--browser-root`), mode
  0700. An existing non-directory, unreadable directory or final symlink
  there refuses the launch, and an existing openable directory is tightened
  to exact 0700. The browser is handed a validated fd-backed profile path so
  a later path swap cannot redirect it. A profile name containing `/` cannot
  have one (refused loudly).
- **Firefox:** launched with `-profile <dir>`; `<dir>/user.js` is
  rewritten on every launch with `intl.accept_languages` from the
  profile locale, tracking protection on, and ICE host-candidate hiding.
- **Chromium** (chromium/chromium-browser/google-chrome/brave):
  `--user-data-dir=<dir>` plus `--lang=<locale>` when set. No preference
  file is edited — Chromium's Preferences JSON is version-brittle and
  locked while running; WebRTC policy in hardened mode comes from the
  extension (or the browser's own settings).
- Extra args after `--` go to the browser untouched. The browser binary
  is found on `PATH`; if none is found the launcher exits 127.
- Preset or directory failures refuse the launch (exit 1) rather than
  silently launching unhardened.

## Conflicts to know about

- **`privacy.resistFingerprinting` forces UTC** in Firefox. Enabling it
  would defeat timezone alignment, so the hardened launch never sets it.
  If you enable it by hand, expect the extension's timezone override and
  the browser's own clock to fight; the leak self-test (M11.1) will flag
  the mismatch.
- Extension overrides and hardened prefs are complementary, not
  redundant: prefs cover startup/behaviour settings, the extension
  covers per-page JS-visible signals (geolocation, `Date`, language).
- Launching the *same* dedicated directory with a second instance while
  one is running can corrupt the profile (browser's own locking);
  Chromium's `--user-data-dir` and Firefox's `-profile` are single-instance
  by design. Use one window per profile, or the browser's new-window
  flags.

## Fingerprint consistency (M10.6)

The extension derives a stable presentation from the daemon's
per-profile seed (deterministic from the profile name): canvas/audio
perturbation, fixed screen properties, same-family UA version pinning,
plus a per-host `Accept-Language` declarativeNetRequest header rule.
Stable beats random: the same profile looks the same every session.
These are script-level overrides — detectable by fingerprinting that
looks for them, and the HTTP `User-Agent` header is not rewritten.
Documented honestly in `extension/README.md`; no invisibility promised.

## Known issue (open, partially re-tested C8): Brave public-host `Accept-Language`

**Status: open for now — automated C8 retest did not reproduce it.**
Filed 2026-12-15 during M10.6 live testing.

C8 retest (2026-12-22, `tests/live/run_c8_live.sh`): headless Brave
159.1.101.63, extension loaded via `Extensions.loadUnpacked`, public host
`example.com` host-resolver-mapped to the local HTTP echo server, same
`modifyHeaders` rule/profile locale (`fr-FR`) — the request arrived with
`Accept-Language: fr-FR,fr;q=0.9,en;q=0.8` (NOT-REPRODUCING). The owner's
GUI Brave profile and a real HTTPS public site were not re-run in C8, so
the issue stays open until that check.

Observed behaviour, all with the same extension and rule
(`modifyHeaders` set `Accept-Language: de-DE,de;q=0.9,en;q=0.8`,
condition `requestDomains: ["example.com"]`, permission
`declarativeNetRequestWithHostAccess` granted):

- Headless Brave, local test host (`example.test`, HTTP and HTTPS):
  rule applies; server-side log shows `de-DE,…` on post-context requests.
- Headless Brave, public hostname (`example.com` host-resolver-mapped
  to a local TLS server): requests stay `en-US,…`.
- Owner's GUI Brave profile, real `example.com`: rule present and
  correct (`getDynamicRules()` verified), permission granted, header
  still `en-US,en;q=0.8` — including after lowering Shields
  fingerprinting for the site.

Working hypothesis was Brave Shields fingerprinting normalization; the
owner's Shields test did **not** flip the header, so the mechanism is
unconfirmed (candidates: Brave's own language handling in its network
stack, a Shields layer beyond the per-site fingerprinting toggle, or a
public-suffix-specific dNR limitation in this Brave build).

Returned-to when: someone can test (a) stock Chromium GUI on a public
site, (b) Brave with Shields globally down, (c) Brave language settings
(`brave://settings/languages`) influence, and (d) whether other
`modifyHeaders` values (e.g. `User-Agent`) apply on public hosts in the
owner profile (earlier experiment: inert under the old permission;
unreached under the new one). Until then: JS-visible language is
aligned; the HTTP header on Brave public sites may carry the real
`en-US` — documented in `extension/README.md`, not hidden.

## Honest limits

- Preset pref names are from documented Firefox/Chromium surface and a
  pref a given version ignores is harmless, but **no live hardened launch
  was tested by the developer** (no browser on the dev host; covered by
  fake-binary tests). First live run is user verification.
- Whether Firefox/Chromium honour the launcher's `TZ` env for their
  internal clock is browser/version behaviour, unverified live. The
  extension overrides are the reliable layer for page-visible time.
- A dedicated profile directory accumulates its own history/cookies per
  profile — that is the point (identity separation), and also means
  "wipe this identity" = delete that directory.
- The in-app browser-protection panel (status, mode choice, one-click
  hardened launch) shipped in M10.7 (Tools → Browser): it shows
  extension activity counters from the daemon, a persisted protection
  mode (off / extension / hardened / both — `off` also stops site
  reporting and the WebRTC policy; `hardened` suppresses extension
  overrides; both off and hardened-only remove a host's Accept-Language
  header rule when its context is fetched; mode changes take effect in a
  running browser on the next context fetch, with turning off logging that a
  previously applied WebRTC setting remains until the browser resets it), and
  hardened launch controls.


## Windows hardened launch (WP15)

`steadipie-win-run.exe --browser firefox|chromium <profile> [-- <args...>]`
provides the Windows equivalent of the hardened profile launch:

- Dedicated data directory under `%LOCALAPPDATA%\<slug>\browsers\<profile>\<kind>`
  (or `--browser-root PATH`), created with private product ACLs. Ancestors are
  validated as real directories without tightening them, reparse points are
  refused, and relative or UNC browser roots fail closed.
- Firefox: `-profile <dir>` plus a rewritten `user.js` (`intl.accept_languages`
  from the profile locale, tracking protection, ICE host hiding). Chromium:
  `--user-data-dir=<dir>` and `--lang=<locale>`.
- Browser discovery: Firefox or Chromium/Chrome/Edge/Brave under
  `LOCALAPPDATA`, `ProgramFiles`, `ProgramFiles(x86)`, then `PATH`; missing
  browser exits 127. Extra arguments after `--` pass through unchanged.
- Profile timezone/locale environment is applied by the same Windows launcher
  path (`TZ` mapped to IANA when possible, `LANG`/`LC_ALL`). `--netns` remains
  unsupported (exit 125). The Browser UI card shows this Windows LocalAppData
  description and launches the sibling `steadipie-win-run.exe`.

Wine tests (`win_launcher`) cover fake browser discovery, argument quoting,
private directory/prefs creation and Firefox/Chromium flags. Real installed
browsers and Windows profile behavior still need a real-VM launch check.
