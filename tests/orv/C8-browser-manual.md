# C8 manual browser procedures

Use for checks the automated headless-Brave suite cannot cover on this host
(`tests/live/run_c8_live.sh`). Run with a scratch browser profile, never the
real profile, unless noted.

## Firefox live check

Prerequisites: Firefox installed; build present; native-messaging manifest
installed for Firefox (see `docs/NATIVE_HOST.md`).

1. Load `extension/firefox/manifest.json` as a temporary add-on in
   `about:debugging#/runtime/this-firefox`.
2. Open `about:preferences#privacy` -> permissions and confirm the extension
   is present and the native host handshake succeeds (visit a test page with
   a site-rule profile; check daemon event log for `browser-context`).
3. Open a ruled test host and verify in DevTools console:
   `Intl.DateTimeFormat().resolvedOptions().timeZone` and
   `navigator.language` match the assigned profile.
4. Verify `Accept-Language` on a local echo server matches the profile
   locale; verify WebRTC ICE gathering exposes no private host candidates
   when the extension is enabled.
5. Reload the temporary add-on and confirm overrides re-apply; restart
   Firefox and repeat step 3.
6. Record PASS/FAIL and Firefox version in `bugReports.md` under C8 follow-up.

## Geolocation coordinates + interstitial live check

Run with a profile that has a geo source with coordinates configured (see
M2.4 geo settings), and an unlocked history store.

1. Geolocation: open a ruled site, grant geolocation permission when asked,
   and confirm `navigator.geolocation.getCurrentPosition` returns the
   profile's approximate coordinates (city-level, stable across reloads).
2. Interstitial: visit a site recorded with a different IP (e.g. switch
   VPN/exit IP, then revisit), confirm the interstitial appears before load,
   lists the old/new IP/region and why it matters, and test Go back /
   Allow once / Allow and remember / Block.
3. Restart the daemon while the browser stays open; revisit and confirm the
   interstitial behavior recovers.

## Brave GUI real-site Accept-Language check

Open the extension in the owner's Brave profile, visit a real HTTPS public
site governed by a site rule, and inspect the server-received header or a
local proxy. Record whether `Accept-Language` matches the profile. This is
the remaining check for the open known issue in `docs/BROWSER.md`.
