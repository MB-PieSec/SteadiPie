# IP reputation check (F19, M11.4)

Off by default. When you turn it on, SteadiPie asks the reputation
services **you list** whether your current public IP is flagged, and warns
you on the Dashboard if any of them says so.

## What is sent, and when

Settings → Network → IP reputation check. When it is on, the daemon sends
your current public IP — and nothing else — to **each address in the list**:

- each time your public IP changes,
- when you enable the check, and
- once when you press **Check now**.

Those services learn your IP, exactly like any website you visit. Nothing
is sent to them while the check is off.

## The suggested sources

**Fill with suggested sources** puts two free lookup sites in the list:

- `https://ipfighter.com/ip-lookup/{ip}` — IPFighter's reputation score
  (0–100) and threat-blacklist check;
- `https://scamalytics.com/ip/{ip}` — Scamalytics' fraud score (0–100)
  and risk label.

You can delete either line, replace them, or add up to four of your own
`https://` addresses containing `{ip}`. An address of your own server is
still welcome: a plain-text reply whose first line starts with `clean` or
`flagged` is understood too.

## How the verdict is formed

Each answer is read on its own terms:

- IPFighter: below 80% counts as flagged (its own bands call 80–100 clean
  and below 80 challenged-or-blocked), as does a non-Clean threat
  blacklist badge.
- Scamalytics: a Medium/High/Very High risk label, or a fraud score of 50
  or more, counts as flagged.
- Your own endpoint: the `clean`/`flagged` first line.

**If any one source flags the IP, the check counts as flagged** and the
Dashboard banner shows each source's summary, for example
`IPFighter 35%; Scamalytics fraud 62 (High Risk)`. Sources disagree
regularly — a Tor exit node, for instance, scored 90% "Good" on IPFighter
and Medium risk on Scamalytics in testing — which is why the per-source
detail is shown instead of only the final word. When at least one source
answers and none flags it, the verdict is clean; when no source answers
in a form we understand, it is unknown, never guessed clean.

These are web pages, not APIs: if a site changes its layout, that source
goes quiet (unknown) until the parser is updated. The fetch verifies TLS
certificates like every other request the daemon makes.

## Where the result shows

- A warning banner on the Dashboard when the current IP is flagged.
- The last verdict, the address checked and how long ago, on the Network
  settings tab.
- Every check in the event log, including failures.

The verdict itself is kept in memory only. After a restart the setting
(on/off and source list) is still there, but the result starts as unknown
until the next check. Changing the reputation source list also clears the
old verdict. Changing or removing the IP-check endpoints clears the known
public IP and the old verdict, so **Check now** is refused with
`no public IP known yet` until an endpoint check succeeds again. A public
IP change clears the previous address's verdict before the new check runs;
an old address's result is never shown as current.
