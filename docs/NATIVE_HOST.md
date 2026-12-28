# Native messaging host (Tier 3 bridge, M10.1)

```
browser extension ⇄ (stdio, length-prefixed JSON) ⇄ steadipie-native-host ⇄ (IPC) ⇄ daemon
```

`steadipie-native-host` is the browser extension's only path to the daemon
(AGENTS.md §7). Browsers speak [native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)
([Chrome reference](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging))
on stdio: a 4-byte little-endian length followed by that many bytes of JSON, in
both directions. The host:

- reads one framed message at a time (max `MW_IPC_MAX_BODY`, 64 KiB; an
  oversized or zero length is fatal — the host exits instead of guessing at
  a frame boundary);
- validates that the message is one flat JSON object with a numeric `id`
  and a non-empty string `cmd` (the same shape the daemon's IPC parser
  accepts). Shape errors get a framed
  `{"id":<id or 0>,"ok":0,"code":"invalid_message","error":"invalid message"}`
  reply and the host keeps serving;
- forwards valid messages byte for byte to the daemon over the usual
  [IPC](IPC_PROTOCOL.md) (one connection per message, like the launcher),
  checks the reply carries
  the same `id`, and frames the daemon's reply back unchanged;
- refuses any `cmd` other than the six the extension sends
  (`browser-context`, `site-visit`, `site-action`, `browser-status`,
  `site-mismatches`, `rules`) with a framed `command not allowed` error
  (`code:"command_not_allowed"`), without opening a daemon connection.
  `site-mismatches` is a read-only state poll; it lets the interstitial page
  notice a resolution made in the desktop app through the same host.
  `browser-status` feeds the extension's toolbar popup and badge; `rules` is
  the read-only rule list shown on its Sites tab. Write commands stay off the
  allow-list.
- answers `daemon unreachable` / `daemon did not answer` /
  `bad daemon reply` with `code:"daemon_unreachable"` /
  `"daemon_no_answer"` / `"bad_reply"` as framed errors instead of hanging
  the extension. The command names, field names and error codes come from
  the shared `include/mw/ipc_proto.h` contract (D1).

The daemon re-validates everything it receives and authenticates the
peer uid against its allow-list (`--users`, default
`/etc/<slug>/users.conf`; root always allowed) before parsing, so this
relay grants a hostile or confused extension only those six commands,
only from an authorized uid. Diagnostics go to stderr only — stdout is the
protocol channel.

Chromium launches the host with the extension origin as `argv[1]`; Firefox
with no arguments. Both are accepted and ignored. `--socket PATH` overrides
the default daemon socket (tests, non-default installs).

## Manifests

Generated from `packaging/native-messaging/*.json.in` at configure time
into the build directory (`<slug>-native-host.chromium.json` /
`.firefox.json`) and installed by the package to:

- Firefox system-wide: `/usr/lib/mozilla/native-messaging-hosts/<slug>_native_host.json`
- Google Chrome: `/etc/opt/chrome/native-messaging-hosts/<slug>_native_host.json`
- Chromium: `/etc/chromium/native-messaging-hosts/<slug>_native_host.json`

For a user-level or Brave install, copy the matching generated manifest
into the browser's native-messaging directory and point `path` at the
installed binary:

- Chromium: `~/.config/chromium/NativeMessagingHosts/<slug>_native_host.json`
- Google Chrome: `~/.config/google-chrome/NativeMessagingHosts/<slug>_native_host.json`
- Brave: `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/<slug>_native_host.json`
- Firefox: `~/.mozilla/native-messaging-hosts/<slug>_native_host.json`

The Chromium extension manifest carries a fixed public `key` (base64 DER
subjectPublicKeyInfo, CMake variable `MW_CHROMIUM_EXTENSION_KEY`); the
extension ID is derived from it and the same ID is placed in the Chromium
native manifest's `allowed_origins` (BUG-076):

1. base64-decode the manifest `key`;
2. compute SHA-256 of those DER bytes;
3. take the first 16 digest bytes;
4. map each nibble (0–15) to the letter `a`–`p` (two letters per byte), giving
   the 32-character extension id.

The fixed key in this tree yields
`jfbgmpoggldmpjceelikdnagcblcinhj` (CMake `MW_CHROMIUM_EXTENSION_ID`).
`tests/test_packaging.py` recomputes the id independently from the generated
manifest's `key` and verifies both the build-tree and packaged Chrome/Chromium
manifests, and verifies every manifest's `path` resolves to the installed
executable helper (`/usr/libexec/<slug>-native-host` for the `/usr` package
build). Changing the key requires updating the derived id and manifest in the
same change. The Firefox id is the fixed `<slug>@example.invalid` gecko id.
A mismatch fails closed: the browser refuses the connection rather than
talking to the wrong host.

## Windows host and registration (WP14)

On Windows the same relay builds as `steadipie-win-native-host.exe` with
binary stdio (`_setmode`); Chrome/Chromium/Edge/Brave pass the extension
origin as an ignored argument and Firefox passes none. Register the per-user
bridge and stage the extension bundle from its sibling `extension` directory:

```
steadipie-win-native-host.exe --register
steadipie-win-native-host.exe --unregister
steadipie-win-native-host.exe --copy-extension D:\some\destination
```

`--register` writes JSON manifests under
`%LOCALAPPDATA%\<slug>\native-messaging\` and sets HKCU default values for
`Software\Google\Chrome\NativeMessagingHosts\<slug>_native_host`,
`Chromium`, `Microsoft\Edge`, `BraveSoftware\Brave-Browser` and
`Mozilla\NativeMessagingHosts`. It also copies the sibling
`extension\chromium` / `extension\firefox` folders to
`%LOCALAPPDATA%\<slug>\extension` with private ACLs. The manifest path is the
current host `.exe` (JSON-escaped); extension IDs match the Linux manifests.
Unregister removes those keys and manifests. CMake also generates inspection
Windows manifests (`<slug>-win-native-host.{chromium,firefox}.json`) and the
extension bundle in the build/source tree. Tests (`win_native_host` under
Wine, plus Node extension tests) cover registration, extension copy and the
framed relay over a fake named-pipe daemon.

## Limits (honest)

- Request/response only: daemon push events are not forwarded yet; the
  extension polls (M10.4 revisits this if needed). Since M10.3 the
  extension uses the host for `browser-context` lookups (per-host
  profile/timezone/locale/coordinates), since M10.4 `site-visit` reports,
  `site-action` interstitial buttons and the read-only `site-mismatches`
  state poll that keeps an open interstitial tab in sync with desktop
  actions, and since the toolbar popup for `browser-status` identity/status
  and the read-only `rules` list.
- Messages are limited to the daemon parser's flat shape (≤18 members,
  string/uint values); nested payloads need a different encoding.
- The extension (M10.2+) is the host's only client; the browser-protection
  panel (M10.7, Tools -> Browser) shows its activity counters, mode choice and
  hardened-launch controls.
