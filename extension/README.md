# Browser extension

The extension is the Tier 3 half of the product: policy and overrides that
only a browser can apply. It talks to the daemon **only** through the
native messaging host — never to the network directly, and never
through a local HTTP endpoint.

Builds are generated from the `.in` templates (product name, slug and ids
come from CMake variables, not literals) into both
`<build>/extension/{chromium,firefox}/` and the gitignored
`extension/{chromium,firefox}/` folders in the source tree — re-run CMake
configure after changing a template. Load one of those *subfolders*
unpacked (not the `extension/` folder itself: it holds templates, no
`manifest.json`): Chromium/Brave `chrome://extensions` → Developer mode →
Load unpacked → pick `extension/chromium` (or the build-dir copy);
Firefox: `about:debugging` → This Firefox → Load Temporary Add-on → pick
`extension/firefox/manifest.json`.

When iterating on templates, re-run `cmake -S . -B <build>` so the
gitignored `extension/{chromium,firefox}/` folders are regenerated, then
reload the unpacked extension in the browser's extensions page.

On Windows, run `<slug>-win-native-host.exe --register` once to register
the per-user native host and stage the extension bundle under
`%LOCALAPPDATA%\<slug>\extension\{chromium,firefox}`; load the matching
folder unpacked in Chromium/Edge/Brave or load `manifest.json` as a temporary
add-on in Firefox. `--unregister` removes the registry entries and manifests.

## Toolbar popup

The extension registers a toolbar action with the product mark (16/32/48/128
PNG icons from `packaging/desktop/icon.svg`) and a three-tab status popup.
The popup reads daemon status through `browser-status` (expanded with the
current IP, geo, matching profile/timezone/locale and daemon version), reads
the read-only `rules` list for the Sites tab, and reads live WebRTC policy
state from the browser privacy API. It adds no permissions and cannot change
protection mode or rules (use the desktop app for those).

- **Main:** daemon state, protection mode, WebRTC policy state, current
  location, public IP and matching profile.
- **Sites:** read-only rules list and pending site-mismatch warning.
- **Details:** connection, location, timezone/locale, WebRTC, overridden APIs,
  daemon version, last contact and memory-only activity counters.

States shown: loading, active (`Extension` or `Extension + hardened`),
`Protection off`, `Hardened only`, and `Daemon unreachable`. The toolbar
badge stays empty while protection is active, shows `OFF` when browser
protection is off, and `!` when the daemon is unreachable.

## Native bridge and browser id

The extension talks only to the native messaging host. The installed system
manifests for Chrome, Chromium and Firefox point `path` at the installed
helper under your installation prefix's libexec directory and allow the
extension's id. The Chromium extension manifest carries a fixed public `key`;
the id is the first 16 bytes of SHA-256 over the base64-decoded DER key, each
nibble mapped to `a`–`p` (the current key gives
`jfbgmpoggldmpjceelikdnagcblcinhj`). The same derivation and the manifest
`path` are checked by `tests/test_packaging.py`; see `docs/NATIVE_HOST.md`.
For a user-level or Brave install copy the matching generated manifest and
keep the id unchanged (re-keying or stripping `key` changes the id and the
browser refuses the bridge).

## What it asks for, and why

| Permission | Why |
|---|---|
| `privacy` | Required to read/write `privacy.network.webRTCIPHandlingPolicy`. Nothing else in the privacy API is touched. |
| `nativeMessaging` | Required by `runtime.connectNative` to reach the native messaging host and daemon for browser context, site visits, interstitial actions, browser status/identity, read-only rules and mismatch state polling. |
| `scripting` | Required for `scripting.executeScript` with `world: "MAIN"` to inject the self-contained override function into each sender tab/frame with the context config as an argument. This replaces the old page-visible MAIN-world handoff. |
| `declarativeNetRequestWithHostAccess` (Chromium only) | Sets the `Accept-Language` request header per host from the profile locale. The plain `declarativeNetRequest` permission is **not** enough on Chromium: header-modifying rules silently never apply without the WithHostAccess variant (verified live in Brave). |
| `declarativeNetRequest` (Firefox) | Firefox uses the regular declarativeNetRequest permission plus `<all_urls>` host permission for the same per-host `Accept-Language` header rules. |
| Host access to all sites (`<all_urls>`) | The `document_start` content script runs on every top-level page and subframe (`all_frames`, `match_about_blank`, and `match_origin_as_fallback`; Firefox 128+) to ask for each frame's browser context and for top-level site visits. It reads the frame hostname (falling back to referrer/origin/parent origin for about:blank/data frames) and nothing when the daemon has no context for the host. Firefox also needs it for header-modifying declarativeNetRequest rules. |

Hostname reporting and the interstitial needed **no new
permission**: reporting rides on the existing host access and the
content script's hostname, and the interstitial redirect uses
`tabs.update` on the sender's own tab id. The interstitial resume
message also uses `tabs.update` on the sender tab.

`overrides.js` defines one self-contained `mwApplyOverrides(cfg)` function.
The background loads it (`importScripts` on Chromium, background script list
on Firefox) and passes it to `scripting.executeScript`; it is not a
web-accessible resource and nothing is exposed on the page's `window`.

## WebRTC policy

On load/install/startup the background script sets
`webRTCIPHandlingPolicy` to `disable_non_proxied_udp`: the most private
mode that does not break WebRTC outright. Sites then see no local/private
ICE candidates; media that needs a public path goes through the proxy/TURN
path the browser is configured with. `proxy_only` is more restrictive but
breaks peer connections without TURN-over-TCP, so it is not forced.

Verified against MDN's `privacy.network` page and Chromium's privacy API
documentation (same enum and setting-object shape in both). If another
extension or an enterprise policy controls the setting, the script logs a
warning to the extension console and leaves it alone; the daemon's leak
self-test checks the actual ICE candidates afterwards.

## Geolocation, timezone, locale overrides

For each frame, the content script asks the background script for that
frame's host *browser context* from the daemon (via the native host,
`browser-context`): the profile a matching site rule names — or the
profile matching the current IP — plus that profile's timezone mode
resolved (custom zone, geo-derived zone for `follow-ip`, none for
`system`), its locale, and city-level coordinates from the geo lookup
with a small deterministic per-profile jitter. The background then calls
`scripting.executeScript` with `target: {tabId, frameIds: [sender.frameId]}`,
`world: "MAIN"`, `func: mwApplyOverrides`, and `args: [cfg]` on both
Chromium and Firefox. The config/seed is passed directly as an argument;
there is no page-visible event, DOM marker, global apply callback, or
config global, so page script cannot read the config or replace the apply
callback. Page CSP is bypassed by the browser-injected execution, and
subframes each get their own per-frame context lookup (Chrome also adds
`match_origin_as_fallback` for data:/blob:/about:blank frames). The
overrides themselves:

- `navigator.geolocation` returns the approximate fix (accuracy 5 km);
  the Permissions API reports geolocation as granted. The Navigator
  prototype getter is patched as well as the instance property.
- `Date.prototype` local getters, `getTimezoneOffset`, and the
  `toString`/`toLocale*` family are patched in place to the target zone;
  the `Date` constructor is a wrapper that does not expose the original
  constructor through its prototype chain, and `Intl.DateTimeFormat`
  defaults to the target zone with the original constructor hidden from its
  prototype `.constructor` property. `toISOString`/UTC stay truthful.
- `navigator.language(s)` and Intl defaults follow the profile locale
  (`de_DE.UTF-8` → `de-DE`); the Navigator prototype getters are patched
  so descriptor lookups return the profile value too. Screen prototype
  getters (`width`/`height`/`colorDepth`/etc.) and `devicePixelRatio` are
  patched for the seeded fingerprint values the same way.

## Hostname reporting + interstitial

At `document_start` the content script first reports the hostname to the
daemon (`site-visit`, via background → native host). The daemon applies
the same judgement as its DNS resolver: locked
history, unknown current IP, an exempt endpoint host, or a site allowed
once all pass silently; a new site is remembered with the current IP; a
site remembered on a different IP answers *blocked* with the mismatch
details. On blocked, the background redirects the tab to
`interstitial.html`, which shows the site, the remembered and current
address (with region when known), why it matters, and four actions —
**Go back**, **Allow once**, **Allow and remember this IP**, **Block this
site** — wired to the daemon's existing `site-action` command, which
only ever acts on the newest blocked site. An Allow once action permits the
single next top-level visit; the following visit checks the site again and
shows the warning if the remembered IP still differs. A reload may resolve
before that next site visit consumes the one-visit allowance, so the
resolution layer resumes refusing once consumed while the interstitial still
intercepts the reload. The daemon receives hostnames only, never URLs. The
original URL is kept only in background memory, keyed by tab id and
mismatch sequence, and is **not** included in the interstitial URL or
browser tab/session history. Allow once/Remember ask the background
(`interstitial-resume`) to navigate the sender tab to that stored URL;
when the background no longer has it (for example after a service-worker
restart), the page shows the “Go back” fallback status. Block still sends
the tab to `about:blank`.

When the interstitial URL carries the mismatch sequence, the open tab
polls the daemon's read-only `site-mismatches` reply through the native
host (about every 700 ms, one request at a time). That keeps both windows
in sync: an **Allow once** or **Allow and remember** chosen in the desktop
app (or the daemon resolving the warning because the remembered IP came
back) makes the interstitial request the stored-URL resume through the
background and load its target; **Block** in the desktop app sends the tab
to `about:blank`; a cleared warning or a newer mismatch shows an
explanatory status instead of a stale action. If the desktop app only
closes the dialog, nothing changes and the browser interstitial stays
valid.

## Fingerprint consistency

Everything is derived from the daemon's per-profile seed (deterministic
from the profile name; stable beats random — the same profile presents
the same values every session):

- **Canvas:** `getImageData`/`toDataURL`/`toBlob` readbacks get a
  deterministic ±1-per-channel perturbation (tainted canvases fall back
  untouched).
- **Audio:** one tiny deterministic perturbation per `AudioBuffer`
  (never accumulating) and per `copyFromChannel`.
- **Screen:** a fixed plausible resolution/color depth/devicePixelRatio
  picked by the seed (real window size is left alone).
- **User agent:** the version is pinned by seed *within the browser
  family and platform already presented* (never a cross-browser costume);
  Chromium's `userAgentData` brands follow. JS-visible only — the HTTP
  `User-Agent` header keeps the real version.
- **Accept-Language header:** a per-host declarativeNetRequest rule set
  by the background from the profile locale. It is installed only in
  extension/both modes; an off or hardened-only context reply removes any
  existing rule for that host.

## Limits

- Live-browser coverage is partial: the live suite includes `tests/live/run_c8_live.sh`,
  an automated headless-Brave CDP suite covering extension load/id, WebRTC
  privacy policy + ICE behavior, timezone/locale overrides, Accept-Language
  (local host and host-resolver-mapped `example.com`), extension
  reload/uninstall+re-add, and daemon/browser restarts. Firefox is probed
  and skipped honestly when absent; stock Chromium is not exercised on the
  test host. Geolocation coordinates and the live interstitial remain
  covered by the Node vm tests and the manual procedure in
  `tests/orv/C8-browser-manual.md`. The Brave public-host retest did not
  reproduce the old Accept-Language issue over mapped HTTP; see
  `docs/BROWSER.md`.
- The setting is per browser profile and resettable outside the extension.
  Browser mode changes made in the UI reach a running browser on the next
  context lookup: enabling re-applies the WebRTC policy; disabling stops
  overrides, header-rule installation and further policy application while
  existing header rules are removed for fetched hosts, but does not clear an
  already-applied browser privacy setting.
- Native-host requests time out after 5 seconds and degrade to applying
  nothing (or no visit reply), rather than hanging the page's context lookup.
  Message relays send each request once for both callback and promise API
  styles. The interstitial's state poll is request/response only (no daemon
  push events are forwarded yet), so desktop-side changes appear on the next
  poll cycle while the page is open.
- The config arrives after an async daemon round-trip, so a very fast
  page may observe real values briefly on first load before the
  `scripting.executeScript` call runs. Firefox/Chromium versions without
  `scripting.executeScript` with `world: "MAIN"` are not supported for
  overrides: the background logs a warning and leaves real values.
- **Workers are not covered.** Dedicated, shared, and service workers
  have their own JS realms that content scripts and `scripting.executeScript`
  do not patch, so they still see the real timezone, locale, screen/canvas/
  audio behavior. Treat workers as a known leak path; the hardened profile
  launcher (system `TZ`/env) avoids the JS layer.
- **Opaque/sandboxed subframes** not matched by `all_frames` /
  `match_about_blank` / `match_origin_as_fallback` (or frames whose origin
  cannot be derived) are not patched. Same-origin, cross-origin, about:blank
  and data:/blob: frames are covered per frame on Chromium and Firefox 128+
  (the Firefox manifest requires 128.0 for `match_origin_as_fallback`).
- The interstitial redirect is best-effort at the extension layer: the
  page load races the daemon round-trip. The hard halt remains the
  daemon DNS resolver's REFUSED when system DNS points at it;
  the interstitial covers setups where DNS enforcement is off or a
  name was cached. Site visits are reported by the top-level frame; the
  interstitial redirect covers top-level navigations, while subframes
  still get their own context overrides.
- Timezone spoofing patches `Date.prototype` getters, `getTimezoneOffset`,
  `toString` and `toLocale*` methods in place, and replaces `Date` with a wrapper that
  does not expose the original constructor through its prototype chain;
  no system-zone label (e.g. `GMT+0330 (Iran Standard Time)`) leaks from
  those getters. Navigator and Screen prototype getters are patched too.
  Residuals: `set*()` date methods keep system-zone semantics, wrapper/
  patched functions remain detectable by fingerprinting that looks for
  overrides, and a page that saves real values before the async injection
  completes can still keep them (documented, not promised away). The
  hardened-profile launcher avoids the JS layer entirely by running the
  browser with the profile's `TZ`.
- Headers: `Accept-Language` is aligned by declarativeNetRequest rule
  (Chromium needs the permission above; older browsers without the API
  are skipped with a warning). **Brave exception (open known issue):**
  on public hostnames in Brave the header is normalized back to
  `en-US,…` despite a correct, granted rule — verified headlessly
  (public hostname vs local name, same browser/extension/rule);
  lowering Shields fingerprinting for the site did not restore it in
  the owner's profile, so the mechanism is unresolved. Tracked in
  `docs/BROWSER.md` ("Known issue"). The JS-visible language stays
  aligned regardless. The HTTP
  `User-Agent` header is **not**
  rewritten — only the JS-visible value is pinned, so a header-vs-JS
  comparison can still tell. Script-level overrides overall (canvas,
  audio, `Date`, UA) are detectable by fingerprinting that looks for
  them; the extension aligns the common signals stably and does not promise
  undetectability.
- Coordinates require a geo source with coordinates; with
  none configured, nothing is spoofed rather than guessing.
