# Geo lookup

The app can turn the current public IP into a country, region, city,
approximate coordinates and [IANA timezone](https://www.iana.org/time-zones). **Nothing is looked up unless you
configure a source**, and the source is only queried **when the public IP
changes** (not on every poll).

Two modes exist; pick one. Settings → Location source (M5.8) picks Off, Online
or Offline database and edits the same values the flags below set; a change
takes effect immediately for the current IP and is persisted (M5.9), so it
survives a daemon restart.

## Online mode (available)

Pass an `https://` URL template containing `{ip}`:

```
steadipie-daemon --endpoint https://api.ipify.org \
    --geo-url 'https://ipwho.is/{ip}?fields=country_code,region,city,latitude,longitude,timezone'
```

Only the first `{ip}` is replaced. The response is read tolerantly: the reader
keeps the fields below and skips anything else (nested objects, arrays,
booleans, null, extra members). Keys, with the alternate spelling some
providers use:

| Key | Meaning |
|---|---|
| `country` / `country_code` | ISO 3166-1 alpha-2, e.g. `DE` |
| `region` / `region_name` | state/province name |
| `city` / `city_name` | city name |
| `loc` | `"latitude,longitude"` as a string (ipinfo.io) |
| `latitude` / `longitude` | numbers (ipwho.is, ip2location, ipapi.co) |
| `timezone` | IANA id as a string, or `{"id": "..."}` nested |
| `timezone.id` | IANA id inside the nested form |

Missing keys are fine; at least one usable field is required. Text values are
truncated to 63 bytes, and quotes, backslashes and control characters are
dropped because the values are re-emitted over IPC. The online source is only
contacted **when the public IP changes**, not on every poll.

Working templates (all verified against the live services):

| Template | Notes |
|---|---|
| `https://ipwho.is/{ip}?fields=country_code,region,city,latitude,longitude,timezone` | free, no token, gives the IANA timezone |
| `https://ipwho.is/{ip}` | same, larger response |
| `https://ipapi.co/{ip}/json/` | free, no token |
| `https://ip2location.io/?ip={ip}` | free tier (1k/day), city + coords, no IANA timezone |
| `https://ipinfo.io/{ip}/json?token=YOUR_TOKEN` | ipinfo's **anonymous** endpoint now answers `403`, so a free token is required |

Any non-200 shows in the log as "the endpoint answered with HTTP, but not
200" (a refusal is not reported as a network failure). A `403` usually means
the service wants a token or is rate-limiting.

**Privacy:** whichever service you choose sees your public IP and the request
headers each time the IP changes. There is no default endpoint. Use your own
server if that matters.

Limits: 4 KiB response, 5s connect, 10s total, TLS verified, redirects refused,
proxy environment variables ignored.

## Offline mode (available)

Point the daemon at a [MaxMind DB](https://maxmind.github.io/MaxMind-DB/) file (MMDB):

```
steadipie-daemon --endpoint https://api.ipify.org \
    --geo-db ~/GeoLite2-City.mmdb
```

**You** download the database from MaxMind (free GeoLite2 account). It is not
bundled or redistributed with the app: the GeoLite2 license does not allow that
without MaxMind's permission. The file is opened read-only and memory-mapped,
and no network request is made for lookups.

GeoLite2-City provides country, region, city, coordinates and an IANA timezone
for IPv4 and IPv6. Other MMDB files work too but may leave fields empty:
a Country-only database has no city, and a timezone-less database leaves
`timezone` blank.

An IP with no database entry produces no geo fields; the daemon logs
`geo lookup failed (offline database): not found`. `--geo-db` and `--geo-url`
cannot be combined.

Building the daemon now needs `libmaxminddb-dev` (Apache-2.0) on top of
libcurl; it is only used to open and query the file.
