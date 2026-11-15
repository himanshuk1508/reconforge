# Active Reconnaissance

Phase 5 performs safe, native active checks against authorized targets. Every
module in this phase requires both a confirmed scope file and the `--authorized`
CLI flag. Active modules use the shared scope guard and never open a connection
until the hostname, resolved addresses, and port have passed validation.

Phase 5 is **complete**. `active.ports`, `active.services`, `active.http`,
`active.tls`, `active.headers`, `active.tech`, `active.methods`,
`active.crawl`, and `active.screenshots` are implemented.

| Slug | Name | Target traffic | Status |
| --- | --- | --- | --- |
| `active.ports` | Active TCP port scanner | TCP connect attempts, no payload | Implemented |
| `active.services` | Service identification | Port-map inference, one scoped `HEAD`, TLS handshake | Implemented |
| `active.http` | HTTP probing | One scoped `GET` per web service | Implemented |
| `active.tls` | TLS analysis | One handshake-only TLS connection per endpoint | Implemented |
| `active.headers` | Security header analysis | None; analyses headers stored by `active.http` | Implemented |
| `active.crawl` | Web crawler | Bounded same-scope `GET` requests plus robots/sitemap reads | Implemented |
| `active.tech` | Technology fingerprinting | One scope-checked `GET` per collected URL, or none with `fetch_html: false` | Implemented |
| `active.methods` | HTTP method checks | One scope-allowed `OPTIONS` request per collected URL | Implemented |
| `active.screenshots` | Optional Playwright screenshots | One scope-checked headless page load per collected URL | Implemented |

---

## `active.ports`

A bounded TCP connect scanner. It scans the target plus in-scope `domain`,
`subdomain`, and `host` assets discovered earlier in the scan, stopping at
`max_hosts`. For each candidate host it:

1. Asks the scope guard to validate the hostname and every resolved address.
2. Pins the validated address literals for the connection attempts.
3. Filters the configured ports through the scope port allowlist.
4. Opens a TCP connection, immediately closes it, and records the outcome.
5. Emits one `service` asset per open host/port pair in `host:port/tcp` form.

The scanner is a **connect scan**: it completes the TCP handshake and closes the
socket. It does not send application data, request banners, use raw sockets, or
perform SYN scanning.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `ports` | common TCP ports | 1–1024 entries | Ports to probe; duplicates are removed. |
| `max_hosts` | `50` | 1–1000 | Candidate hosts scanned per run. |
| `max_addresses` | `4` | 1–32 | Validated addresses tried per host. |
| `concurrency` | `20` | 1–100 | Concurrent connection attempts. |
| `connect_timeout_s` | `2.0` | 0.1–10 | Timeout for each connection attempt. |

The default port set is:

```text
21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587,
993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017
```

Every connection attempt acquires the scan's shared rate limiter, so
`rate_limit.global_rps` and `rate_limit.per_host_rps` apply to port scanning
exactly as they do to HTTP requests. Cancellation is checked before host
resolution and before every connection attempt.

### Scope behaviour

- The target and known assets are filtered to the target tree before probing.
- `allow.ports` is optional. When it is set, ports outside the list are skipped
  and counted in `scope_filtered_ports`; when it is absent, the configured port
  set is not restricted further.
- If a hostname resolves to any address outside scope, the guard fails closed,
  the host is skipped, and the module reports a scope error. Other hosts continue.
- A DNS or scope failure for one host produces a `partial` result; successful
  hosts still emit service assets.

### Metrics and findings

The module records `hosts`, `hosts_resolved`, `ports`, `scope_filtered_ports`,
`attempts`, `open`, `closed`, `timeouts`, and `probe_errors`. Closed ports,
timeouts, and connection errors are ordinary probe outcomes, not module errors.

When at least one port is open, the module emits one `active.ports` finding with
the host and open-port counts plus a bounded sample of open services. No finding
is emitted when every probe is closed or filtered.

### Example

```yaml
version: 1
name: lab-ports
description: Scan two ports on an authorized lab target.
modules: [active.ports]
options:
  active.ports:
    ports: [80, 443]
    max_hosts: 5
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-ports.yml --authorized
```

The built-in `standard` and `deep` profiles include `active.ports` because they
select the `active` category. The default `safe` profile does not.

---

## `active.services`

A conservative service identification pass. It prefers the `service` assets
emitted by `active.ports`; `active.services` declares `active.ports` as a
dependency, so the engine splits the two into consecutive sub-phases and injects
the port-scan results before service identification starts. When no port-scan
assets exist (for example, `-m active.services` alone), it performs its own
bounded connect scan over `ports` first, unless `fallback_scan` is disabled.

For each open host/port pair it:

1. Re-validates the stored address and the port against the scope guard.
2. Maps the port to a service name using a fixed port table.
3. Sends a single scope-checked `HEAD` request to known web ports.
4. Performs a TLS handshake against known TLS ports and records protocol, cipher,
   ALPN, and certificate metadata when the certificate verifies.
5. Emits one `service` asset in `host:port/tcp` form with the identification
   attributes.

It does **not** prompt for banners, send application payloads, submit forms, or
run protocol-specific probes. An unknown port is reported with
`service: unknown` rather than guessed.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `ports` | common TCP ports | 1–1024 entries | Ports for the fallback scan; duplicates are removed. |
| `max_hosts` | `50` | 1–1000 | Candidate hosts, whether consumed or scanned. |
| `max_addresses` | `4` | 1–32 | Validated addresses tried per host during the fallback scan. |
| `concurrency` | `10` | 1–50 | Concurrent identification and connection attempts. |
| `connect_timeout_s` | `2.0` | 0.1–10 | Fallback connect-scan timeout. |
| `tls_timeout_s` | `5.0` | 0.5–15 | TLS handshake timeout. |
| `probe_http` | `true` | boolean | Send the single `HEAD` request to web ports. |
| `probe_tls` | `true` | boolean | Perform TLS handshakes on TLS ports. |
| `fallback_scan` | `true` | boolean | Scan `ports` when no port-scan assets are available. |

Web probes use `http` for ports `80` and `8080`, and `https` for `443` and
`8443`. TLS handshakes are limited to `443`, `465`, `636`, `990`, `993`, `995`,
and `8443`. Certificate verification is attempted first; if it fails, a second
unverified handshake records the endpoint as TLS with `tls_trusted: false` and
only fingerprint-level certificate metadata. Both the `HEAD` request and every TLS
handshake acquire the shared rate limiter.

### Metrics and findings

The module records `hosts`, `candidates`, `known_service_assets`,
`scope_filtered_ports`, `identified`, `unknown`, `tls`, `http`, and `errors`.
When the fallback scan runs it also records `hosts_resolved`, `ports`, `attempts`,
and `open`. One aggregate `active.services` finding lists a bounded sample of
identified services. Ports that answer the TCP handshake but have no known
service name are kept as assets with `service: unknown`.

### Example

```yaml
version: 1
name: lab-services
description: Scan common ports and identify what answers.
modules: [active.ports, active.services]
options:
  active.ports:
    ports: [80, 443, 8080, 8443]
    max_hosts: 5
  active.services:
    max_hosts: 5
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-services.yml --authorized
```

---

## `active.http`

Bounded HTTP probing. The module prefers `service` assets that `active.services`
marked with an `http_scheme` and declares `active.services` as a dependency, so
the engine runs it in a later sub-phase with the identified services injected.
When service assets exist but none are web, the module skips instead of falling
back. When no service assets exist at all (for example, `-m active.http` alone),
it probes the target plus earlier in-scope host assets directly, trying the
configured schemes in order and keeping the first response per host.

For each web target it sends exactly one scope-checked `GET` through
`ScopedHttpClient`, which validates the initial URL and every redirect hop. It
records:

- status code and final URL after the scope-checked redirect chain;
- the page title from the first 256 KiB of the response, entity-decoded,
  whitespace-collapsed, and capped at 200 characters;
- SHA-256 and byte length of the bounded response body;
- `server`, `content-type`, redirect count, scheme, port, and elapsed time;
- a curated, bounded subset of response headers (no `set-cookie`, authorization,
  or other sensitive headers) for later analysis by `active.headers`;
- the originating service asset (or the direct-probe fallback) as
  `target_source`.

It does **not** submit forms or credentials, send state-changing methods, crawl
links, or follow out-of-scope redirects. Scope violations are module errors;
ordinary network timeouts and connection failures are counted as failed probes
without failing the module.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_hosts` | `50` | 1–1000 | Hosts considered from service or fallback assets. |
| `concurrency` | `5` | 1–50 | Concurrent probes. |
| `schemes` | `["https", "http"]` | non-empty, `http`/`https` | Fallback scheme order per host. |
| `max_redirects` | `5` | 0–10 | Scope-checked redirects followed per request. |

### Metrics and findings

The module records `hosts`, `targets`, `responded`, `redirected`, `failed`, and
`errors`. `failed` counts probe attempts that ended in a network error; a host
can fail one scheme and still respond on the next. One aggregate `active.http`
finding lists a bounded sample of status codes, titles, and redirect counts.

### Example

```yaml
version: 1
name: lab-http
description: Identify web services, then probe their front page.
modules: [active.ports, active.services, active.http]
options:
  active.ports:
    ports: [80, 443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.http:
    max_hosts: 5
    max_redirects: 3
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-http.yml --authorized
```

---

## `active.tls`

TLS posture analysis. The module prefers `service` assets that `active.services`
already marked with `tls: true` and declares `active.services` as a dependency.
When none are available (for example, `-m active.tls` alone), it performs a
bounded connect scan over `ports` first, unless `fallback_scan` is disabled.

For each endpoint it:

1. Re-validates the stored address and the port through the scope guard.
2. Performs one handshake-only TLS connection, closing it before any application
   data is sent.
3. Records the negotiated protocol, cipher, key size, and ALPN.
4. Records certificate subject, issuer, serial, validity window, SANs, and the
   SHA-256 fingerprint of the presented leaf certificate.
5. Records SHA-256 fingerprints of the presented chain when the Python `ssl`
   module exposes `get_unverified_chain()`; otherwise chain data is omitted.
6. Emits one enriched `service` asset per endpoint and one `certificate` asset per
   unique fingerprint.

It does not enumerate cipher suites, grade the configuration against an external
rubric, build a trust path, or send application data. Certificate verification is
attempted first; an untrusted endpoint is still inspected through a second
unverified handshake and reported with `tls_trusted: false`.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `ports` | `443, 465, 636, 990, 993, 995, 8443` | 1–1024 entries | Ports for the fallback scan; duplicates are removed. |
| `max_hosts` | `50` | 1–1000 | Candidate hosts, whether consumed or scanned. |
| `max_addresses` | `4` | 1–32 | Validated addresses tried per host during the fallback scan. |
| `concurrency` | `5` | 1–50 | Concurrent handshakes and fallback connection attempts. |
| `connect_timeout_s` | `2.0` | 0.1–10 | Fallback connect-scan timeout. |
| `handshake_timeout_s` | `5.0` | 0.5–15 | TLS handshake timeout. |
| `expiry_warning_days` | `30` | 0–365 | Window for the expiring-certificate finding. |
| `fallback_scan` | `true` | boolean | Scan `ports` when no TLS service assets are available. |

### Findings

One aggregate `active.tls` finding summarises every endpoint. Additional findings
are emitted only when the condition occurs:

| Type | Severity | Condition |
| --- | --- | --- |
| `active.tls.untrusted` | Low | The presented chain did not verify against the trust store. |
| `active.tls.expired` | Medium | The certificate is past `notAfter`. |
| `active.tls.expiring` | Low | The certificate expires within `expiry_warning_days`. |
| `active.tls.weak_protocol` | Medium | The endpoint negotiated SSLv3, TLSv1.0, or TLSv1.1. |

The module records `hosts`, `candidates`, `known_tls_services`,
`scope_filtered_ports`, `probed`, `tls`, `trusted`, `untrusted`, `expired`,
`expiring`, `weak_protocol`, `chains`, `failed`, and `errors`. Handshake failures
are ordinary probe outcomes, not module errors; scope failures are module errors.

### Example

```yaml
version: 1
name: lab-tls
description: Identify web services, then analyse their TLS posture.
modules: [active.ports, active.services, active.tls]
options:
  active.ports:
    ports: [443, 8443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.tls:
    max_hosts: 5
    expiry_warning_days: 60
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-tls.yml --authorized
```

---

## `active.headers`

Network-free security header analysis. The module declares `active.http` as a
dependency and consumes the scoped `url` assets it emitted. It never contacts the
target; every judgement is made from the curated response headers that
`active.http` stored, and it skips cleanly when no URL assets or no stored
headers are available.

For each collected response it checks six baseline headers and reports gaps,
weak values, and version disclosure:

| Header | Applies to | Weak when |
| --- | --- | --- |
| `strict-transport-security` | HTTPS responses | `max-age` is missing or `0`. |
| `content-security-policy` | HTML responses | Contains `'unsafe-inline'`. |
| `x-content-type-options` | every response | Value is not `nosniff`. |
| `x-frame-options` | every response | Value is not `DENY` or `SAMEORIGIN`. |
| `referrer-policy` | every response | Value contains `unsafe-url`. |
| `permissions-policy` | every response | Missing only. |

The module re-emits each analysed `url` asset with `security_headers`,
`missing_security_headers`, `weak_security_headers`, and `disclosures`
attributes. The engine merge keeps the original response `headers` and unions
`module_sources`, so later phases retain both the raw curated headers and the
analysis.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_urls` | `100` | 1–1000 | Collected URL assets inspected per run. |
| `check_csp` | `true` | boolean | Require CSP on HTML responses. |
| `check_hsts` | `true` | boolean | Require HSTS on HTTPS responses. |
| `flag_inline_csp` | `true` | boolean | Report `'unsafe-inline'` in CSP. |

### Findings

One aggregate `active.headers` finding summarises the responses. Additional
findings are emitted only when the condition occurs:

| Type | Severity | Condition |
| --- | --- | --- |
| `active.headers.missing` | Low | A baseline header is absent from at least one response. |
| `active.headers.weak` | Low | A present header uses a value that weakens it. |
| `active.headers.disclosure` | Informational | A response exposes `server`, `x-powered-by`, `x-aspnet-version`, or `x-generator`. |

The module records `urls_considered`, `analysed`, `with_disclosures`, `missing`,
`weak`, and `errors`. It has no network failure mode: scope violations are
impossible because it sends no requests, and missing inputs produce a `skipped`
result with a note pointing at `active.http`.

### Example

```yaml
version: 1
name: lab-headers
description: Probe the front page, then analyse its security headers.
modules: [active.ports, active.services, active.http, active.headers]
options:
  active.ports:
    ports: [443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.http:
    max_hosts: 5
  active.headers:
    max_urls: 20
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-headers.yml --authorized
```

---

## `active.tech`

Active technology fingerprinting. The module declares `active.http` as a
dependency and consumes the in-scope `url` assets it emitted. By default it
re-fetches each selected URL once with a scope-checked `GET`, then matches a
bundled signature table against the response headers, the HTML body, and the URL
path. It never submits forms, follows page links, or probes well-known paths;
every detection records the evidence that produced it.

The signature table covers common web servers, proxies, CDNs, languages,
frameworks, CMS platforms, JavaScript libraries, analytics, and font hosts. It
matches four kinds of evidence:

- **Headers:** `server`, `x-powered-by`, `x-generator`, `x-aspnet-version`,
  `via`, and `cf-ray` values.
- **HTML markers:** framework and CMS asset paths, script hosts, and analytics
  URLs.
- **Meta generator:** a `<meta name="generator">` value, including the reversed
  attribute order.
- **Path extensions:** `.php`, `.aspx`, `.ashx`, and `.jsp` on the requested URL.

Several markers can corroborate one technology. The module merges them into a
single `technology` asset whose confidence is the highest matched signature and
whose `sources` list names each contributing evidence type. Version numbers are
extracted only from header and generator values, never guessed. Bodies are read
up to 512 KiB and HTML markers are ignored unless the response is HTML or does
not declare a content type.

Set `fetch_html: false` to make the module network-free: it then fingerprints
only the curated headers that `active.http` stored and skips cleanly when no URL
asset carries them. When no URL assets exist at all, the module falls back to
probing the target and earlier in-scope hosts directly over HTTPS and HTTP,
subject to the same bounds.

Detections are emitted as `technology` assets. The `value` keeps the display
name, the `normalized` form is casefolded, and attributes record `category`,
`confidence`, `sources`, up to 20 matches, hosts, URLs, and versions.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_urls` | `50` | 1–1000 | In-scope URL assets fingerprinted per run. |
| `concurrency` | `5` | 1–50 | Concurrent scope-checked fetches. |
| `max_redirects` | `3` | 0–10 | Scope-checked redirect hops per fetch. |
| `fetch_html` | `true` | boolean | Fetch bodies; `false` uses only stored headers. |
| `max_technologies` | `100` | 1–500 | Technology assets emitted per run. |

### Findings

One aggregate `active.tech` finding is emitted when at least one technology is
detected:

| Type | Severity | Condition |
| --- | --- | --- |
| `active.tech` | Informational | At least one signature matched an in-scope response. |

Its evidence lists each technology with category, confidence, sources, and
versions. The module records `urls`, `fetched`, `technologies`, `truncated`,
`failed`, and `errors`. Scope-blocked fetches become `scope.denied` errors and
degrade the result to `partial`; ordinary network failures are counted and noted
without failing the run. The module never sends a scope-escaping request: each
redirect hop is re-validated by the shared client.

### Example

```yaml
version: 1
name: lab-tech
description: Probe the front page, then fingerprint the served technology.
modules: [active.ports, active.services, active.http, active.tech]
options:
  active.ports:
    ports: [443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.http:
    max_hosts: 5
  active.tech:
    max_urls: 20
    fetch_html: true
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-tech.yml --authorized
```

---

## `active.methods`

Scoped HTTP method checks. The module declares `active.http` as a dependency and
consumes the in-scope `url` assets it emitted. For each URL it sends one request
per configured method, but only for methods the scope file explicitly allows;
methods filtered out by scope are never sent. If the scope file allows none of
the configured methods, the module skips with a note that names the allowed set.

Only safe, idempotent methods may be configured: `OPTIONS`, `GET`, and `HEAD`.
The default is `OPTIONS`, which is the standard way to learn what a server
advertises without changing state. The module never sends `PUT`, `DELETE`,
`PATCH`, `CONNECT`, or `TRACE`; if an `Allow` header advertises one of those, it
reports it instead.

Redirects are not followed by default. A redirect response is recorded as a
`redirected` outcome rather than an error, so no out-of-scope hop is contacted.
Raising `max_redirects` lets the scope-checked client follow hops, with each one
re-validated.

Each `Allow` header is parsed into a bounded set of method tokens and merged
across the responses for a URL. The module re-emits the URL asset with
`method_status`, `advertised_methods`, `method_redirects`, and
`method_failures`, so later phases can see the observed methods without another
request.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `methods` | `[OPTIONS]` | subset of `GET`, `HEAD`, `OPTIONS` | Methods probed, intersected with `allow.methods`. |
| `max_urls` | `50` | 1–1000 | In-scope URL assets probed per run. |
| `concurrency` | `5` | 1–50 | Concurrent method probes. |
| `max_redirects` | `0` | 0–10 | Scope-checked redirect hops per probe. |

### Findings

| Type | Severity | Condition |
| --- | --- | --- |
| `active.methods` | Informational | At least one method probe completed. |
| `active.methods.risky` | Low | A response advertises `PUT`, `DELETE`, `PATCH`, `CONNECT`, or `TRACE`. |

The aggregate finding lists each URL's status codes, advertised methods,
redirects, and failures. The risky finding carries the URL-to-method mapping so
an operator can review authorization controls for methods this module
deliberately does not send. Metrics are `urls`, `methods`, `probes`,
`advertised`, `risky`, `redirected`, `failed`, and `errors`. Scope-blocked probes
become `scope.denied` errors and degrade the result to `partial`; redirect-limit
outcomes and ordinary network failures are counted without failing the run.

### Example

The scope file must allow `OPTIONS`; the built-in default of `GET, HEAD` is not
enough for the default method configuration.

```yaml
# scope.yml (excerpt)
allow:
  domains: [example.com]
  methods: [GET, HEAD, OPTIONS]
```

```yaml
version: 1
name: lab-methods
description: Probe the front page, then check its advertised HTTP methods.
modules: [active.ports, active.services, active.http, active.methods]
options:
  active.ports:
    ports: [443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.http:
    max_hosts: 5
  active.methods:
    max_urls: 20
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-methods.yml --authorized
```

---

## `active.crawl`

A bounded, same-scope web crawler. The module declares `active.http` as a
dependency and seeds from the in-scope `url` assets it emitted. When no URL
assets exist it falls back to fetching the target and earlier in-scope hosts
directly. Crawling requires `GET` in the scope file's `allow.methods`; otherwise
the module skips with a note rather than sending a disallowed request.

Traversal is breadth-first. Each fetched HTML response is parsed for `href`
links, which are resolved against the final URL, normalized, filtered to
`http`/`https`, and checked against the scope matcher before they are queued.
Out-of-scope links are counted and never requested. Common static and binary
extensions (stylesheets, scripts, images, archives, documents, fonts, and XML)
are skipped so the page budget goes to documents. The crawl stops at
`max_depth` and `max_pages`; a non-empty queue at the end marks the run as
truncated.

`robots.txt` is fetched once per origin and cached. The module selects the group
whose `User-agent` matches the configured user agent (or `*`), applies
longest-match `Allow`/`Disallow` rules, and never requests a disallowed URL. A
missing or unreachable `robots.txt` is treated as allow-all, with a note.
Sitemaps are used when `use_sitemaps` is enabled: URLs declared by
`Sitemap:` directives are fetched, and `/sitemap.xml` is tried when no directive
exists. Only same-scope `<loc>` entries become depth-zero seeds, and at most
`max_sitemaps` sitemap documents are read.

Each fetched page is re-emitted as a `url` asset with `status_code`,
`content_type`, `depth`, `discovered_from`, and the number of links extracted.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_pages` | `50` | 1–500 | Pages fetched per run. |
| `max_depth` | `2` | 0–5 | Link depth below the seeds. |
| `concurrency` | `5` | 1–32 | Concurrent page fetches. |
| `max_links_per_page` | `200` | 1–500 | Links extracted from one response. |
| `max_redirects` | `2` | 0–10 | Scope-checked redirect hops per request. |
| `respect_robots` | `true` | boolean | Honour `robots.txt` rules. |
| `use_sitemaps` | `true` | boolean | Seed from sitemaps. |
| `max_sitemaps` | `3` | 0–10 | Sitemap documents read per run. |

### Findings

| Type | Severity | Condition |
| --- | --- | --- |
| `active.crawl` | Informational | At least one page was fetched. |

The aggregate finding lists each page's URL, status, depth, and link count, plus
the number of discovered, robots-blocked, and out-of-scope links and the number
of sitemaps read. Metrics are `seeds`, `pages`, `discovered`, `robots_blocked`,
`out_of_scope`, `sitemaps`, `origins`, `failed`, `errors`, and `truncated`.
Scope-blocked requests become `scope.denied` errors and degrade the result to
`partial`; ordinary network failures are counted without failing the run.

### Example

```yaml
version: 1
name: lab-crawl
description: Probe the front page, then crawl a bounded slice of the site.
modules: [active.ports, active.services, active.http, active.crawl]
options:
  active.ports:
    ports: [443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.http:
    max_hosts: 5
  active.crawl:
    max_pages: 25
    max_depth: 2
    respect_robots: true
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-crawl.yml --authorized
```

---

## `active.screenshots`

Optional headless screenshots. The module declares `active.http` as a dependency,
consumes the in-scope `url` assets it emitted, and asks the scan context's browser
interface to render each page to PNG. When no URL assets exist it falls back to
the target and earlier in-scope hosts, trying the scope-allowed schemes in order.
Every URL is re-checked against the scope matcher with method `GET` before the
browser is asked to load it.

Screenshots are optional and disabled by default. To use the module:

1. Install the extra: `pip install -e ".[browser]"`.
2. Install a browser binary: `playwright install chromium`.
3. Enable the browser in configuration: `browser.enabled: true`, or set
   `RECONFORGE_BROWSER_ENABLED=1`.

When Playwright is missing, its browser binaries are absent, capture fails, or
`browser.enabled` is false, the module skips cleanly with a note and an install
hint instead of failing the scan. No paid service or hosted browser is used.

Each capture emits one `document` asset whose `value` is the page URL and whose
attributes carry `content_type: image/png`, `width`, `height`, `bytes`, and a
`data_base64` data URL. Captures larger than 5 MiB are rejected, and at most
20 MiB of PNG data is retained per run. A single aggregate finding records the
captured URLs and dimensions.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_urls` | `10` | 1–100 | In-scope URLs captured per run. |
| `concurrency` | `2` | 1–10 | Capture coroutines; the browser serializes page operations. |
| `timeout_s` | `10.0` | 1–60 | Hard navigation timeout per page. |
| `width` | `1280` | 320–3840 | Viewport width in pixels. |
| `height` | `720` | 240–2160 | Viewport height in pixels. |
| `wait_for_load` | `true` | boolean | Wait for `load`; `false` waits only for `DOMContentLoaded`. |

Global browser settings live under `browser`: `enabled` (default `false`),
`timeout_s` (default `8.0`), `width` (default `1280`), and `height` (default
`720`). The module's own `width`, `height`, and `timeout_s` control each capture.

### Findings and metrics

| Type | Severity | Condition |
| --- | --- | --- |
| `active.screenshots` | Informational | At least one screenshot was captured. |

Metrics are `urls`, `captured`, `failed`, and `errors`. Scope-blocked captures
become `scope.denied` errors and degrade the result to `partial`; missing browser
support and ordinary capture failures are counted and noted without failing the
run.

### Example

```yaml
version: 1
name: lab-screenshots
description: Probe the front page, then capture a screenshot.
modules: [active.ports, active.services, active.http, active.screenshots]
options:
  active.ports:
    ports: [443]
    max_hosts: 5
  active.services:
    max_hosts: 5
  active.http:
    max_hosts: 5
  active.screenshots:
    max_urls: 5
requires_authorization: true
```

```bash
RECONFORGE_BROWSER_ENABLED=1 reconforge scan example.com \
  --profile lab-screenshots.yml --authorized
```

---

## Current limitations

- Screenshots require the optional Playwright extra and a separately installed
  browser binary; the module skips rather than bundling a browser. It does not
  capture full-page images, video, PDFs, or authenticated sessions.
- `active.crawl` does not execute JavaScript, parse sitemap indexes recursively,
  honour `<meta name="robots">` directives, or normalize query parameters. It
  follows `href` links only and sends no forms or state-changing requests.
- HTTP probing fetches only one document per web service. It does not parse
  forms, follow links, or download additional resources.
- Service names come from a static port table. The module does not inspect
  banners or protocol responses for version information.
- `active.http` records the final response hash and title, but it does not detect
  soft-404 pages or compare responses across hosts.
- `active.tls` records the certificate and chain fingerprints, but it does not
  build or validate a trust path itself, enumerate supported cipher suites, or
  produce a letter grade.
- `active.headers` evaluates only the curated headers that `active.http` stored.
  It does not follow redirects itself, inspect bodies, or score a response against
  a full compliance rubric.
- `active.tech` relies on a small bundled signature table. It does not query a
  vulnerability database, infer versions from asset hashes, or probe well-known
  paths, so it can miss technologies that leave no matching header, HTML marker,
  or generator tag.
- `active.methods` reports methods advertised by `Allow` but does not test them.
  A server that accepts a state-changing method without advertising it is not
  detected, and the module does not assess per-path authorization.
- None of the active modules has per-port or per-host shard checkpointing; an
  interrupted run restarts the module and relies on asset deduplication.
