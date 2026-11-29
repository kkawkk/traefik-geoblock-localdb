# GeoBlock (local DB) — Traefik plugin

[![CI](https://github.com/kkawkk/traefik-geoblock-localdb/actions/workflows/ci.yml/badge.svg)](https://github.com/kkawkk/traefik-geoblock-localdb/actions/workflows/ci.yml)
[![Security scan](https://github.com/kkawkk/traefik-geoblock-localdb/actions/workflows/security-scan.yml/badge.svg)](https://github.com/kkawkk/traefik-geoblock-localdb/actions/workflows/security-scan.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Allow or block requests by country. Every lookup runs against a **local
database inside Traefik**, so no request, and no new visitor IP, ever causes a
call to an external geolocation API. The plugin downloads the database itself
and keeps it up to date.

- **Self-updating database:** downloads [DB-IP Country Lite](https://db-ip.com/db/lite.php)
  (free, no account or key), caches it on disk and checks for a new monthly
  release on a configurable interval (default 7 days). It also works with any
  other MMDB file (MaxMind GeoLite2, IPinfo Lite), downloaded or local.
- **Fails closed:** a failed or broken download keeps the working database.
  A configuration mistake makes Traefik drop the routes that use the
  middleware (they answer 404) instead of quietly letting everything through.
  Details in [Failure behaviour](#failure-behaviour).
- **Spoofing-resistant client IP:** uses the TCP peer address; forwarded
  headers are only honoured from proxies you list in `trustedProxies`.
- **Explains its decisions in Traefik's access log:** the block reason, and
  optionally country, ASN and AS organization, go into request headers that
  the access log can record. Clients never see them.
- **Standard library only:** no third-party Go modules, no `unsafe`.

> **Attribution:** IP geolocation by [DB-IP](https://db-ip.com), licensed
> under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
> The plugin does not ship the database; your Traefik downloads it from DB-IP.
> If you use the default database, DB-IP's licence asks you to credit DB-IP
> with a link to `https://db-ip.com` where you use its results (see
> [their terms](https://db-ip.com/db/lite.php)). The `blockedBody` option is an
> easy place to put that link.

## Installation

Static configuration:

```yaml
experimental:
  plugins:
    geoblock:
      moduleName: github.com/kkawkk/traefik-geoblock-localdb
      version: v1.0.2
```

## Usage

`defaultAction` is required and picks the mode:

| `defaultAction` | Behaviour | List used |
|---|---|---|
| `block` | Block everyone **except** countries in `allowedCountries`. | `allowedCountries` |
| `allow` | Allow everyone **except** countries in `blockedCountries`. | `blockedCountries` |

You can keep both lists in the configuration and switch modes. The list the
current mode doesn't use is ignored, and a log line says so.

Only visitors from the US and Canada:

```yaml
http:
  middlewares:
    geoblock:
      plugin:
        geoblock:
          defaultAction: block
          allowedCountries: [US, CA]
          cacheDir: /data/geoblock   # put this on a volume
```

Everyone except a few countries:

```yaml
          defaultAction: allow
          blockedCountries: [KP, IR]
```

Docker labels:

```yaml
labels:
  - traefik.http.middlewares.geoblock.plugin.geoblock.defaultAction=block
  - traefik.http.middlewares.geoblock.plugin.geoblock.allowedCountries=US,CA
  - traefik.http.middlewares.geoblock.plugin.geoblock.cacheDir=/data/geoblock
  - traefik.http.routers.myapp.middlewares=geoblock
```

### Full example

Every option, with comments. Each one is tagged:

- `[required]`: must be set. Only `defaultAction` is.
- `[optional, default: …]`: can be deleted; the default is what you get without it.

Lines commented out with `#` are alternatives to the line above them.

Static configuration (`traefik.yml`):

```yaml
experimental:
  plugins:
    geoblock:
      moduleName: github.com/kkawkk/traefik-geoblock-localdb
      version: v1.0.2

entryPoints:
  websecure:
    address: ":443"
    # [optional] Only if Traefik sits behind a proxy/CDN: let Traefik keep
    # their X-Forwarded-For. Use the same ranges as trustedProxies below.
    forwardedHeaders:
      trustedIPs: ["10.0.0.0/8"]

# [optional] Record the plugin's decision and enrichment in the access log.
accessLog:
  format: json
  fields:
    headers:
      defaultMode: drop
      names:
        X-Geoblock-Reason: keep
        X-Geoblock-Country: keep
        X-Geoblock-ASN: keep
        X-Geoblock-AS-Org: keep
```

Dynamic configuration:

```yaml
http:
  middlewares:
    geoblock:
      plugin:
        geoblock:
          # ---- Rules -------------------------------------------------------

          # [required] "block": block everyone except allowedCountries.
          #            "allow": allow everyone except blockedCountries.
          # Also applies to public IPs the database has no country for.
          defaultAction: block

          # [optional, default: none] ISO 3166-1 alpha-2 codes. Both lists
          # may be set; defaultAction decides which one is used.
          allowedCountries: [US, CA]          # used when defaultAction: block
          blockedCountries: [KP, IR]          # used when defaultAction: allow

          # [optional, default: none] IPs or CIDRs that override the country
          # rules. If an address matches both lists, the more specific prefix
          # wins; a tie blocks.
          allowedIPs:
            - 203.0.113.10                    # e.g. your monitoring service
            - 2001:db8:1234::/48
          blockedIPs:
            - 198.51.100.0/24

          # [optional, default: true] Allow private, loopback, link-local and
          # CGNAT addresses (health checks, internal clients). They have no
          # country.
          allowPrivate: true

          # ---- Client IP ---------------------------------------------------

          # [optional, default: none] Proxies in front of Traefik (load
          # balancer, CDN). Only when the TCP peer is one of these is
          # clientIPHeader trusted. Leave unset if clients connect to Traefik
          # directly. Never use 0.0.0.0/0.
          trustedProxies:
            - 10.0.0.0/8
          # [optional, default: X-Forwarded-For] Header with the real client
          # IP, read only from trusted proxies. X-Forwarded-For: right-most
          # untrusted address is used. Single-value headers such as
          # CF-Connecting-IP also work.
          clientIPHeader: X-Forwarded-For

          # ---- Headers for the access log and backends ----------------------
          # Set on the request (never sent to the client). Client-supplied
          # copies are always removed.

          # [optional, default: X-Geoblock-Reason] Why a request was blocked,
          # e.g. "country_not_allowed country=US ip=192.0.2.1". "-" disables it.
          reasonHeader: X-Geoblock-Reason
          # [optional, default: off] Enrichment on allowed and blocked
          # requests. Set a header name to enable each one.
          countryHeader: X-Geoblock-Country   # e.g. "US"
          asnHeader: X-Geoblock-ASN           # e.g. "AS15169" (needs ASN data)
          asOrgHeader: X-Geoblock-AS-Org      # e.g. "Google LLC" (needs ASN data)

          # ---- Blocked response ----------------------------------------------

          # [optional, default: 403] Status code for blocked requests.
          blockedStatusCode: 403
          # [optional, default: empty] Plain-text body (max 4096 bytes). Empty
          # sends only the status code, so Traefik's errors middleware can
          # serve a custom page.
          blockedBody: "Access from your region is not available. IP geolocation by DB-IP (https://db-ip.com)"

          # [optional, default: false] Let requests through while no database
          # is loaded yet (only before the very first download finishes).
          failOpen: false
          # [optional, default: false] Also write each blocked request to
          # Traefik's log (INF line).
          logBlocked: false

          # ---- Databases -----------------------------------------------------

          # [optional, default: the DB-IP Country Lite URL below] Country
          # database, downloaded and refreshed automatically. {YYYY} and {MM}
          # expand to the current year and month; until the new month is
          # published, the previous one is used.
          databaseURL: "https://download.db-ip.com/free/dbip-country-lite-{YYYY}-{MM}.mmdb.gz"
          # [optional, default: none] Alternative: a local MMDB file you manage
          # yourself (disables downloads for the country database; reloaded
          # when the file changes).
          # databaseFile: /data/geoip/country.mmdb

          # [optional, default: none] ASN database, for asnHeader / asOrgHeader.
          # Without it, ASN data comes from the country database if it has
          # any (IPinfo Lite does).
          asnDatabaseURL: "https://download.db-ip.com/free/dbip-asn-lite-{YYYY}-{MM}.mmdb.gz"
          # [optional, default: none] Alternative: a local ASN MMDB file.
          # asnDatabaseFile: /data/geoip/asn.mmdb

          # [optional, default: $TMPDIR/traefik-geoblock-localdb] Where
          # downloads are stored. Mount a volume here so restarts don't need
          # a new download.
          cacheDir: /data/geoblock
          # [optional, default: 7d] How often to check for a new database ("d"
          # or Go durations like "12h"; minimum 1h). Month-stamped files are
          # never fetched twice.
          updateInterval: 7d
          # [optional, default: 256] Size limit for a decompressed database,
          # in MB.
          maxDatabaseSizeMB: 256

  routers:
    myapp:
      rule: Host(`example.com`)
      entryPoints: [websecure]
      middlewares: [geoblock]
      service: myapp
```

### All options

| Option | Default | Description |
|---|---|---|
| `defaultAction` | **required** | `block` or `allow`, see above. Also applies to public addresses the database has no country for. |
| `allowedCountries` | – | ISO 3166-1 alpha-2 codes allowed in `block` mode. |
| `blockedCountries` | – | Codes blocked in `allow` mode. |
| `allowedIPs` | – | IPs/CIDRs always allowed, whatever their country. |
| `blockedIPs` | – | IPs/CIDRs always blocked. If an address matches both lists, the more specific prefix wins; a tie blocks. |
| `allowPrivate` | `true` | Allow private, loopback, link-local and CGNAT addresses (they have no country). |
| `trustedProxies` | – | IPs/CIDRs of proxies in front of Traefik (load balancer, CDN). |
| `clientIPHeader` | `X-Forwarded-For` | Header holding the client IP, read **only** when the peer is a trusted proxy. With `X-Forwarded-For` the right-most untrusted address is used; other headers (e.g. `CF-Connecting-IP`) must hold exactly one address. |
| `countryHeader` | – | Enrichment: request header that gets the client's country, e.g. `X-Geoblock-Country: US`. |
| `asnHeader` | – | Enrichment: request header that gets the client's AS number, e.g. `X-Geoblock-ASN: AS15169`. Needs ASN data (see `asnDatabaseURL`). |
| `asOrgHeader` | – | Enrichment: request header that gets the AS organization, e.g. `X-Geoblock-AS-Org: Google LLC`. |
| `reasonHeader` | `X-Geoblock-Reason` | Request header that records why a request was blocked, for the access log (see below). `-` disables it. |
| `blockedStatusCode` | `403` | Status code for blocked requests. |
| `blockedBody` | empty | Optional plain-text body for blocked requests (max 4096 bytes). Empty sends just the status code; use Traefik's `errors` middleware for a custom page (see below). |
| `failOpen` | `false` | Let requests through while no database is available (only possible before the very first download completes). |
| `logBlocked` | `false` | Also write each blocked request to Traefik's own log (stdout, as an `INF` line). Off: blocked requests show up only in the access log, with the reason if `X-Geoblock-Reason` is kept there. |
| `databaseURL` | DB-IP Country Lite | https URL of an `.mmdb` or `.mmdb.gz`. `{YYYY}` and `{MM}` expand to the current year and month; if the current month isn't published yet, the previous month is used and checked again daily. |
| `asnDatabaseURL` | – | ASN database for the ASN headers, e.g. DB-IP ASN Lite: `https://download.db-ip.com/free/dbip-asn-lite-{YYYY}-{MM}.mmdb.gz`. Without it, ASN data comes from the main database if it has any (IPinfo Lite does). |
| `asnDatabaseFile` | – | Local ASN MMDB file instead of a download. |
| `databaseFile` | – | Use a local MMDB file you manage yourself instead of downloading. Changes are picked up within a minute. |
| `cacheDir` | `$TMPDIR/traefik-geoblock-localdb` | Where the downloaded database is stored. **Mount a volume** so restarts don't need a download. |
| `updateInterval` | `7d` | How often to check for a new database (`d` or Go durations such as `12h`; minimum `1h`). DB-IP publishes monthly, and month-stamped files are never downloaded twice. |
| `maxDatabaseSizeMB` | `256` | Size limit for the decompressed database. |

### Why was a request blocked? (access log)

Each blocked request gets a reason in a **request** header such as

```
X-Geoblock-Reason: country_not_allowed country=US ip=8.8.8.8
```

Traefik's access log keeps a reference to the request headers and reads them
after the response is sent, so the reason can be logged. It is never sent to
the client (it isn't a response header), and allowed requests don't carry it.
A client-supplied `X-Geoblock-Reason` is always removed, so it cannot be
forged. Enable it in the static configuration:

```yaml
accessLog:
  format: json
  fields:
    headers:
      defaultMode: drop
      names:
        X-Geoblock-Reason: keep
```

The JSON access log then contains `"request_X-Geoblock-Reason": "country_blocked country=RU ip=77.88.55.88"`.

| Reason | Meaning |
|---|---|
| `ip_blocked` | Matched `blockedIPs`. |
| `country_blocked` | Country is in `blockedCountries`. |
| `country_not_allowed` | `block` mode, country isn't in `allowedCountries`. |
| `unknown_country` | Public IP the database has no country for, in `block` mode. |
| `private_address` | Private/loopback address and `allowPrivate: false`. |
| `database_unavailable` | No database loaded yet and `failOpen: false`. |
| `lookup_error` | The database returned an error (corrupt file). |
| `invalid_client_ip` | The client address (or the trusted proxy's header) couldn't be parsed. |

### Enrichment headers (country, ASN) for the access log and backends

`countryHeader`, `asnHeader` and `asOrgHeader` add what the databases know
about the client to the **request**, for allowed *and* blocked requests:

- allowed requests carry them to your backend (useful for analytics or app logic);
- blocked requests aren't forwarded, but Traefik's access log can still record them;
- client-supplied copies are always removed, so they can't be forged. That
  includes other spellings such as `X_Geoblock_Country` or
  `x-geoblock-country`, which CGI-style backends (PHP, some WSGI servers) would
  otherwise treat as the same header;
- values from the database are stripped of control characters and capped at
  128 characters before going into a header; country codes that aren't two
  letters are treated as unknown;
- private addresses get no enrichment headers.

```yaml
# dynamic configuration
          countryHeader: X-Geoblock-Country
          asnHeader: X-Geoblock-ASN
          asOrgHeader: X-Geoblock-AS-Org
          asnDatabaseURL: "https://download.db-ip.com/free/dbip-asn-lite-{YYYY}-{MM}.mmdb.gz"

# static configuration
accessLog:
  format: json
  fields:
    headers:
      defaultMode: drop
      names:
        X-Geoblock-Reason: keep
        X-Geoblock-Country: keep
        X-Geoblock-ASN: keep
        X-Geoblock-AS-Org: keep
```

Go normalizes header names, so the JSON access log fields are
`request_X-Geoblock-Country`, `request_X-Geoblock-Asn`,
`request_X-Geoblock-As-Org` and `request_X-Geoblock-Reason`.

The ASN database is a second download (about 5 MB, also CC BY 4.0 from
DB-IP) with the same caching and update rules.

### Behind a CDN or load balancer

Without `trustedProxies` the plugin only trusts the TCP peer. If Traefik sits
behind another proxy, every request would appear to come from that proxy, so
list it:

```yaml
          trustedProxies: ["10.0.0.0/8"]         # your load balancer
          # Cloudflare: list Cloudflare's ranges and use their header
          # clientIPHeader: CF-Connecting-IP
```

Traefik itself also has to trust them, or it removes `X-Forwarded-For`
before any middleware runs (the plugin then sees only the proxy's address):

```yaml
# static configuration
entryPoints:
  websecure:
    forwardedHeaders:
      trustedIPs: ["10.0.0.0/8"]   # same proxies as trustedProxies
```

Never put `0.0.0.0/0` in `trustedProxies` (or set `forwardedHeaders.insecure`):
anyone could then pick their country by sending `X-Forwarded-For`.

### Using another database

```yaml
          # MaxMind GeoLite2 (needs a free license key; the key is redacted from logs)
          databaseURL: "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"
```

The downloader accepts plain or gzipped `.mmdb` files, not tarballs. For
tarball-only sources, download and unpack the file yourself (cron, a sidecar)
and point `databaseFile` at it. It is reloaded automatically when it changes.

## Custom block page

By default a blocked client gets only the status code (403) with an empty
body. To show your own page, put Traefik's `errors` middleware **before**
geoblock in the chain:

```yaml
http:
  routers:
    myapp:
      middlewares: [blocked-page, geoblock]
  middlewares:
    blocked-page:
      errors:
        status: ["403"]
        service: my-error-pages
        query: "/blocked.html"
```

For a simple text instead, set `blockedBody`, for example
`"Access from your region is not available. IP geolocation by DB-IP (https://db-ip.com)"`.

## Failure behaviour

| Situation | What clients get |
|---|---|
| Invalid configuration (typo, missing `defaultAction`, bad CIDR…) | Traefik logs the error and drops the routers that use this middleware: **404**. Other routers keep working. The backend is never exposed unprotected. |
| No database yet (first start before the download finishes, or an unreadable `databaseFile`) | Public clients are blocked with `blockedStatusCode` (reason `database_unavailable`). With `failOpen: true` they are let through instead. |
| A database update fails | Nothing changes: the previous database keeps working, and the update is retried after an hour. |

With `cacheDir` on a volume, "no database yet" only happens on the very
first start.

## How updates work

- One updater runs per database source, shared by every middleware instance
  that uses it. Traefik configuration reloads don't restart it.
- On startup, a cached database loads from disk straight away. Downloads
  happen in the background and never delay requests.
- Downloads are https-only (redirects to http are refused), size-limited,
  decompressed into a temporary file, parsed and test-queried. The test
  queries look up well-known public resolvers (1.1.1.1 and 8.8.8.8), which
  must resolve to a country (or, for `asnDatabaseURL`, an ASN). This catches
  an empty or wrong file, such as an ASN database given as `databaseURL`.
  Only then is the file atomically renamed into place and swapped in. On
  failure the current database stays and the download is retried after an
  hour. A local `databaseFile` gets the same checks on every reload.

## Development

```sh
make lint test test-yaegi   # Yaegi is the interpreter Traefik runs plugins in
go test -run '^$' -fuzz '^FuzzOpenMMDB$' -fuzztime 60s   # also FuzzClientIP
GEOBLOCK_TEST_DB=dbip-country-lite-2026-11.mmdb.gz go test -run TestRealDatabase -v
```

Releases: push a tag `vX.Y.Z`. The release workflow runs CI and publishes a
GitHub Release; nothing in the code needs bumping.

## License

Apache License 2.0. See [LICENSE](LICENSE). The DB-IP database is a separate
work under CC BY 4.0 and is not distributed with this plugin.
