# ReconForge Architecture

Status: Phase 0 design baseline. Nothing described here is implemented yet.
This document is the contract that Phase 1 onwards must satisfy. Changes to the
contract require updating this file and an ADR entry in section 20.

---

## 1. Goals and constraints

### Goals

1. Provide useful reconnaissance with **native Python** implementations, without
   requiring any external binary or paid API.
2. Enforce **authorized scope** mechanically before and during every active
   operation.
3. Produce **one structured result model** that storage, reporting, plugins, and
   the CLI all consume.
4. Make long scans **resumable** and **cancellable** without corrupting state.
5. Keep the codebase **extensible**: adding a module should not require changes
   to the engine, storage, or reporting layers.
6. Stay **free**: permissive open-source dependencies, public data sources,
   optional free-tier credentials only.

### Constraints

- Python 3.12+, Linux (Kali, Ubuntu, Debian, Parrot), POSIX behaviour.
- CLI in Typer, presentation in Rich, HTTP in HTTPX, DNS in dnspython,
  persistence in SQLite, configuration in YAML, parsing in BeautifulSoup4.
- No mandatory daemon, cloud service, container runtime, or database server.
- No exploitation or credential attacks, by design and by policy.

### Non-goals

- Vulnerability exploitation, brute-force login, password spraying.
- Stealth/evasion, anti-forensics, or detection bypass.
- Distributed scanning orchestration across multiple hosts.
- Real-time collaborative multi-user operation.
- A web UI in the 1.0 timeframe.

---

## 2. System context and trust boundaries

```text
       +---------------------+
       |   Operator (human)  |
       +----------+----------+
                  | CLI flags, scope file, profiles
                  v
+-----------------+------------------+        +-----------------------------+
|          ReconForge process        |        |  Untrusted external world   |
|                                    |        |                             |
|  +-----------+   +--------------+  |  TLS   |  - Target web/DNS services  |
|  |    CLI    |-->| Core engine  |  |------->|  - Public data providers    |
|  +-----------+   +------+-------+  |  DNS   |    (RDAP, CT, Wayback, ...) |
|                         |          |        |  - Optional local binaries  |
|                  +------v-------+  |        |    (subfinder, nmap, ...)   |
|                  | Scope guard  |  |        +--------------+--------------+
|                  +------+-------+  |                       |
|                         |          |                       | tool output is
|                  +------v-------+  |                       | untrusted input
|                  | Network/tool |<-+-----------------------+
|                  |    layer     |  |
|                  +------+-------+  |
|                         |          |
|                  +------v-------+  |
|                  |   Storage    |  |
|                  +------+-------+  |
|                         |          |
|                  +------v-------+  |
|                  |  Reporting   |  |
|                  +--------------+  |
+------------------------------------+
```

Trust boundaries:

| Boundary | Treat as | Controls |
| --- | --- | --- |
| Operator input (flags, YAML) | Semi-trusted, may be mistaken | Typed validation, actionable errors, no eval |
| Scope file | Authoritative for targets | Immutable compile, digest recorded in audit |
| Network responses | Untrusted | Size caps, timeouts, parsing guards, no auto-follow of out-of-scope redirects |
| External tool output | Untrusted | JSON parsing, re-validation against scope, size caps |
| Plugin code | Untrusted until explicitly trusted | Disabled by default, allowlist + digest, API version check |
| Local database | Sensitive (may contain customer data) | Filesystem permissions `0600`, no secrets stored |
| Reports | Sensitive | Redaction pass, explicit output path, formula-injection guard in CSV |

The **scope guard** is the only component allowed to authorize network egress
for active operations. Modules cannot bypass it because they receive a
pre-configured network client rather than raw sockets.

---

## 3. Layered architecture

```text
+-----------------------------------------------------------------------+
| Presentation        reconforge.cli (Typer commands, Rich rendering)   |
+-----------------------------------------------------------------------+
| Orchestration       core.engine, core.scheduler, core.profiles,       |
|                     core.registry, core.context, cancellation         |
+-----------------------------------------------------------------------+
| Capability          modules.passive | subdomains | active | fuzz |    |
|                     osint | vuln  (all implement modules.base)        |
+-----------------------------------------------------------------------+
| Services            scope.guard | net.client/dns/ratelimit |           |
|                     providers (crt.sh, Wayback, RDAP, ipwho.is,       |
|                     GitHub) | integrations.tools | storage |          |
|                     reporting | plugins                                 |
+-----------------------------------------------------------------------+
| Domain              models.assets | findings | results | enums        |
|                     config schema, errors                             |
+-----------------------------------------------------------------------+
| Platform            Python 3.12 stdlib, SQLite, asyncio, ssl          |
+-----------------------------------------------------------------------+
```

Dependency rule: arrows point **downwards only**. `models`, `errors`, and
`config.schema` are leaf packages. `cli` may import anything; nothing imports
`cli`. Modules import services, never other modules.

---

## 4. Component responsibilities

| Component | Responsibility | Must not |
| --- | --- | --- |
| `cli` | Parse arguments, load config, confirm authorization, call engine, render progress/results | Contain scan logic or direct SQL |
| `core.engine` | Plan a scan from a profile, select modules, enforce phase order, persist results, write checkpoints | Know provider-specific details |
| `core.scheduler` | Bounded concurrency, retry policy, timeouts, cancellation propagation | Retry scope violations |
| `core.registry` | Discover built-in modules and trusted plugins, validate metadata | Import plugin code before trust checks |
| `core.context` | Immutable per-scan services bundle (target, scope, HTTP, DNS, providers, config, sink, logger, cancel token, tool runner) | Hold mutable global state |
| `config` | Load YAML, merge precedence, validate, expose typed models | Log or persist secret values |
| `scope` | Compile scope spec, match domains/IPs/ports/methods, validate redirects, expose allow/deny decisions | Perform I/O except DNS validation |
| `net` | Shared async HTTP client, DNS resolver, token-bucket rate limiting, retries, response caps | Allow an unvalidated request |
| `modules` | Perform one category of reconnaissance, emit assets/findings | Write to SQLite, spawn tools directly, ignore scope |
| `integrations` | Detect and safely execute optional binaries, parse their JSON output | Use a shell, run without timeout, trust output blindly |
| `storage` | Schema migrations, repositories, deduplication, cache, audit log, checkpoints | Contain business logic |
| `reporting` | Build a report document, render JSON/Markdown/HTML/CSV | Mutate scan state |
| `plugins` | Manifest validation, trust decisions, entry-point loading | Auto-execute unknown code |

---

## 5. Scan lifecycle

```text
1. Parse CLI
2. Load config (defaults <- user <- workspace <- env <- flags)
3. Resolve workspace (create/open) and load scope file
4. Compile scope -> immutable ScopeMatcher + digest
5. If any selected module requires authorization:
     a. require explicit confirmation (--authorized, or interactive prompt)
     b. require a non-empty allowlist
     c. record authorization reference + scope digest in the audit log
6. Resolve inputs (targets, domains, URLs) and validate each against scope
7. Build the module plan from the profile, ordered by phase:
     passive -> subdomains -> active -> fuzz -> osint -> vuln
     (each phase may consume assets produced by earlier phases)
8. Execute through the scheduler:
     a. per-module timeout and cancellation token
     b. stream assets/findings into the storage sink
     c. persist module_run summary and checkpoint after every module
9. Aggregate, deduplicate, and finalize the scan
10. Optionally render reports
11. Write final audit entry and exit with a defined status code
```

Resumption reads the scan checkpoint: completed module runs are not re-executed;
modules that support partial state continue from their last batch. Modules that
do not support partial state re-run idempotently, relying on deduplication.

Phase ordering is strict for `scan` profiles. Single-purpose commands
(`passive`, `active`, ...) run only their own phase but still share storage and
scope.

The engine groups planned modules by `ModuleCategory` into sequential phases. A
phase completes and persists before the next begins, so later phases can read
earlier results. After each phase the engine builds a deduplicated asset set from
both returned and streamed assets and injects it through
`ExecutionContext.known_assets`. Modules in the same phase do not see each
other's assets by default; a module that declares a same-category dependency
starts a new sub-phase, so the dependency's assets are persisted and injected
before it runs. Ten modules consume this contract: `subdomain.merge`
deduplicates and scores the earlier-phase host assets, `subdomain.alive` probes
only in-scope `domain`, `subdomain`, and `host` assets that sit at or below the
scan target, `active.ports` scans the target plus those same in-scope host
assets, `active.services` consumes the `service` assets from `active.ports`,
`active.http` consumes the web `service` assets from `active.services`,
`active.tls` consumes the TLS `service` assets from `active.services`,
`active.headers` consumes the URL assets from `active.http`, and `active.tech`
re-fetches those same URL assets for fingerprinting. `active.methods` also
consumes URL assets from `active.http` but sends only methods the scope file
allows, and `active.crawl` walks links starting from those URL assets. When a
later module re-emits an asset with richer attributes, the merge keeps the
earlier keys and lets the later module's values win, while `module_sources`
accumulates every contributor.

---

## 6. Module contract

Every capability is a `BaseModule` subclass. The engine owns execution,
persistence, retries, and reporting; the module owns domain logic.

```python
# Design contract - implemented in Phase 1.
from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from reconforge.core.context import ExecutionContext
from reconforge.models.enums import ModuleCategory
from reconforge.models.results import ModuleResult


@dataclass(frozen=True, slots=True)
class PassiveDnsConfig:
    include_dnssec: bool = True
    max_answers: int = 500


class DnsEnumModule(BaseModule):
    name: ClassVar[str] = "DNS Enumeration"
    slug: ClassVar[str] = "passive.dns_enum"
    description: ClassVar[str] = "Enumerate common DNS records and DNSSEC posture."
    category: ClassVar[ModuleCategory] = ModuleCategory.PASSIVE
    requires_authorization: ClassVar[bool] = False
    requires_network: ClassVar[bool] = True
    dependencies: ClassVar[tuple[str, ...]] = ("dnspython",)

    config_type: ClassVar[type[PassiveDnsConfig]] = PassiveDnsConfig

    async def run(self, ctx: ExecutionContext, config: PassiveDnsConfig) -> ModuleResult:
        ...
```

Required metadata:

| Field | Purpose |
| --- | --- |
| `name` | Human-readable name |
| `slug` | Stable machine identifier (`phase.technique`), used in storage and reports |
| `description` | One sentence shown by `reconforge config modules` |
| `category` | `passive`, `subdomain`, `active`, `fuzz`, `osint`, `vuln` |
| `requires_authorization` | Forces confirmation and scope checks |
| `requires_network` | Skipped in `--offline` mode when false |
| `dependencies` | Python packages or external binaries needed |
| `config_type` | Dataclass with defaults and validation |

Lifecycle hooks (optional, all async): `preflight(ctx, config)` for dependency
and policy checks, `run(ctx, config)` for work, `cleanup(ctx)` guaranteed by the
engine. An exception in any hook becomes a `ModuleResult(status="error")`; it
never aborts the whole scan unless the module is marked `critical = True`.

Modules may emit incrementally through `ctx.sink.emit_asset(...)` and
`ctx.sink.emit_finding(...)` for long scans; the returned `ModuleResult` always
contains the final summary and is the authoritative record. Modules never open
database connections.

---

## 7. Result envelope and domain model

### Result envelope

```text
ModuleResult
  module: str                # slug
  category: ModuleCategory
  target: str                # the input the module was asked about
  status: ok | partial | skipped | error
  started_at / finished_at   # timezone-aware UTC
  assets: tuple[Asset, ...]
  findings: tuple[Finding, ...]
  errors: tuple[ModuleError, ...]
  metrics: dict[str, int | float]   # requests, items, cache hits, duration
  notes: tuple[str, ...]     # e.g. "provider rate limited, partial data"
```

`ModuleError` carries `code`, `message`, `retryable`, and optional `context`
(redacted). Raw provider payloads are stored only in the bounded `raw_results`
table for debugging and are redacted/truncated.

### Asset model

An asset is a normalized, deduplicated entity in a workspace:

| Kind | Example | Normalization |
| --- | --- | --- |
| `domain` | `example.com` | lowercase, IDNA, strip trailing dot |
| `subdomain` | `api.example.com` | as domain |
| `host` | `api.example.com` | domain or IP literal |
| `ip` | `203.0.113.10` | `ipaddress` canonical form |
| `netblock` | `203.0.113.0/24` | network address form |
| `asn` | `AS64500` | uppercase, numeric part only |
| `url` | `https://api.example.com/v1` | scheme/host lowercase, default port removed, fragment stripped |
| `endpoint` | `GET https://api.example.com/v1` | method + normalized URL |
| `service` | `203.0.113.10:443/tcp` | canonical address:port/proto |
| `certificate` | SHA-256 fingerprint | hex lowercase |
| `email` | `security@example.com` | lowercase, validated syntax |
| `organization` | `Example Inc.` | trimmed, case-folded key |
| `technology` | `nginx 1.25` | name + optional version key |
| `document` | URL or path | normalized URL |
| `cloud_resource` | `example-bucket.s3.amazonaws.com` | as host |

Deduplication key: `(workspace_id, kind, normalized_value)`. Findings use
`sha256(slug + finding_type + asset_key + normalized_evidence)`.

Assets carry `in_scope: bool`. Out-of-scope assets discovered passively are
stored for context but are **never** queued for active work. Promotion requires
an explicit operator action (`reconforge scope add`) or an explicit
`--include-discovered` flag, and still must match the allowlist.

### Finding model

Findings represent observations, not exploits: exposed configuration, missing
security headers, expired certificates, public documents, technology versions,
and correlated CVE matches. Severity: `info | low | medium | high | critical`;
confidence: `low | medium | high`. Every finding has evidence and at least one
reference (URL or module slug).

---

## 8. Scope engine

### Scope specification (YAML)

```yaml
# workspaces/<slug>/scope.yml
version: 1
authorization:
  reference: "HackerOne program #12345"   # free-form, recorded in audit
  confirmed: true                         # must match CLI confirmation
allow:
  domains:
    - example.com            # includes subdomains by default
  ips:
    - 203.0.113.0/24
  ports: [80, 443, 8080, 8443]
  schemes: [http, https]
  methods: [GET, HEAD]
deny:
  domains: [internal.example.com]
  ips: [203.0.113.128/25]
limits:
  global_rps: 2
  per_host_rps: 1
  max_concurrency: 8
  request_timeout_s: 10
  max_redirects: 5
  allow_private_addresses: false      # lab mode only
```

### Matching rules

- Domain match is exact or suffix with a dot boundary (`.example.com`); no
  substring matching.
- A domain allowlist entry includes its subdomains unless
  `include_subdomains: false`.
- IP allowlist entries are CIDR blocks; a hostname is allowed only if **all**
  resolved addresses are inside allowed blocks (unless IP scope is unset, in
  which case domain scope governs, but reserved ranges remain denied).
- Deny rules always win over allow rules.
- Ports, schemes, and methods are intersected with module needs; a module cannot
  escalate to a method or port the scope forbids. HTTP ports are checked through
  `ScopeMatcher.check_url()`, TCP probes through `ScopeGuard.require_port()`.
- Default policy: **deny** for active operations. Passive providers are queried
  only for the named target, never for arbitrary discovered domains.
- Reserved, loopback, link-local, multicast, and cloud-metadata ranges are
  always denied unless `allow_private_addresses` is explicitly enabled, and
  169.254.169.254 is never allowed.

### Enforcement points

1. **Plan time** — reject targets before queuing.
2. **Request time** — the HTTP transport validates URL, host, and every redirect
   hop; the DNS layer validates resolved addresses before connect.
3. **Tool time** — target lists handed to binaries are pre-filtered; parsed
   output is re-validated and out-of-scope results are tagged, not queued.
4. **Storage time** — assets are persisted with an `in_scope` flag derived from
   the matcher, never from module claims.
5. **Report time** — out-of-scope assets are clearly separated or omitted from
   active-scan sections.

Redirects are followed manually (HTTPX `follow_redirects=False`): each `Location`
is resolved, re-checked against scheme/host/IP scope, limited to
`max_redirects`, and cross-origin requests drop sensitive headers. HTTPS-to-HTTP
downgrades are refused by default.

### DNS rebinding defence

Before connecting, the resolver validates every A/AAAA answer. The transport
pins the validated address for the request lifetime so a second resolution
cannot swap in a forbidden address. If a provider or CDN legitimately rotates
addresses mid-scan, the request fails closed and is reported as a scope denial,
not retried.

---

## 9. Network layer

One `httpx.AsyncClient` per scan, created by `net.client.build_client(ctx)`:

- HTTP/2 optional (extra dependency), HTTP/1.1 by default.
- Explicit connect/read/write/pool timeouts from config.
- Bounded connection pool aligned with concurrency.
- Custom `User-Agent` with version and project URL.
- `verify=True` by default; `--insecure-tls` is opt-in, per scan, and logged.
- Automatic decompression with a **response size cap** (default 10 MiB) and
  content-type allowlist for parsers.
- Cookie jar disabled (recon does not need sessions); credentials never sent.
- Retries only for idempotent methods on connection errors, 429, and 5xx, with
  exponential backoff plus jitter; never retry a scope denial.
- Rate limiting: global token bucket + per-registrable-domain bucket. Defaults
  are conservative (2 rps global, 1 rps per host, burst 2). Passive API
  providers get their own quota and a cache-backed TTL.
- HTTP cache: `cache` table keyed by `(provider, request_fingerprint)`, honoring
  provider TTLs so repeated scans do not burn free-tier quotas.
- DNS: `dns.asyncresolver` with a bounded in-memory LRU, configurable
  nameservers, and a hard per-query timeout.

Passive modules use a separate provider transport (`providers.http`) rather than
`ScopedHttpClient`. Provider endpoints are infrastructure, not targets, so they
are governed by a fixed per-adapter host allowlist, HTTPS-only URLs, no redirect
following, a bounded response body, and the shared rate limiter. Responses are
schema-validated and cached in the `cache` table through `StorageProviderCache`.
Provider failures never abort the scan: rate limiting yields a `partial` result
and other provider errors yield an `error` result for that module only.

Subdomain modules either query public indexes through that same provider
transport (`subdomain.passive`) or resolve wordlist candidates through
`net.dns.DnsQuery` (`subdomain.bruteforce`). Candidate names are normalised and
rejected unless they sit strictly below the scan target. Brute force uses the
scan's shared `HostRateLimiter`, processes candidates in cancellation-aware
shards, and detects wildcard zones with several random probe labels before
discarding answers that only repeat the catch-all set. `subdomain.merge` is
network-free: it consumes the injected asset set, unions provenance, and scores
confidence deterministically. See [SUBDOMAINS.md](SUBDOMAINS.md).

OSINT modules use the same provider transport but never contact the target.
`osint.github` sends one bounded repository-search query to `api.github.com`,
keeps only explicitly public metadata, and emits repository URLs, organization
owners, and confidence-scored informational findings. An optional token is
resolved through `SecretStore` from the environment variable named by
`providers.github.token_env`; it is never cached, logged, or written to reports.
Authenticated and anonymous requests use different cache discriminators while
the secret itself stays out of the cache key. See [OSINT.md](OSINT.md).

Active TCP work goes through `net.ports.TcpConnector`, injected on
`ExecutionContext.tcp`. It accepts only validated IP literals, never resolves
names, opens a connection with a hard timeout, closes it immediately, and reports
`open`, `closed`, `timeout`, or `error` as a probe outcome. `active.ports`
resolves each candidate host through `ScopeGuard.require_host()`, pins the
unwrapped address literals, checks every port with `require_port()`, and takes a
token from the shared `HostRateLimiter` before each attempt.

`active.services` consumes those `service` assets, or falls back to the same
bounded connect scan. It maps ports to names from a fixed table, sends one
scope-checked `HEAD` through `ScopedHttpClient` to web ports, and uses
`net.tls.TlsInspector` (injected on `ExecutionContext.tls`) on TLS ports. The
inspector opens a handshake-only connection, tries certificate verification
first, and retries unverified so an untrusted endpoint is still classified as
TLS without vouching for its certificate. It never prompts for banners or sends
application payloads.

`active.http` consumes the resulting web `service` assets and sends one `GET`
per target through the same `ScopedHttpClient`, which revalidates the initial
URL and every redirect hop. It extracts a bounded title, hashes the bounded
response body with SHA-256, and emits a `url` asset with status, final URL,
redirect chain, and response metadata. Only when no service assets exist does it
fall back to direct host probing, trying the configured schemes in order. It
does not crawl, submit forms, or send state-changing methods. See
[ACTIVE.md](ACTIVE.md).

`active.tls` consumes the `service` assets marked `tls: true` and re-inspects
each endpoint with one handshake-only connection through the same inspector. It
uses the negotiated protocol, cipher, ALPN, certificate metadata, and the
inspector's fingerprint and optional chain fingerprints to emit enriched
`service` assets, unique `certificate` assets, and findings for untrusted,
expired, expiring, and weak-protocol endpoints. When no TLS service assets exist
it performs its own bounded fallback connect scan over its TLS port list. It
does not enumerate cipher suites, grade configurations, or send application
data. See [ACTIVE.md](ACTIVE.md).

`active.headers` is network-free. It consumes the `url` assets emitted by
`active.http`, reads the curated response headers stored in their attributes,
and re-emits each analysed URL with `security_headers`,
`missing_security_headers`, `weak_security_headers`, and `disclosures`. It never
sends a request, so it adds no new scope surface. See [ACTIVE.md](ACTIVE.md).

`active.tech` consumes the same `url` assets but re-fetches each one once with a
scope-checked `GET`, bounded by concurrency and redirect limits. It matches
bundled signatures against response headers, HTML markers, generator tags, and
URL extensions, then emits `technology` assets whose attributes carry category,
confidence, evidence sources, versions, and affected hosts and URLs. A
`fetch_html: false` option keeps it network-free by reading only the stored
curated headers. See [ACTIVE.md](ACTIVE.md).

`active.methods` consumes the URL assets and sends one request per URL and
configured method, but only for methods present in the scope file's
`allow.methods`. It defaults to `OPTIONS`, refuses to send state-changing methods,
does not follow redirects by default, parses `Allow` headers, and re-emits each
URL with the observed statuses and advertised methods. See [ACTIVE.md](ACTIVE.md).

`active.crawl` also starts from the `active.http` URL assets. It walks same-scope
links breadth-first under depth, page, and per-page link limits, uses the scope
matcher to discard out-of-scope links before queuing them, honours `robots.txt`
per origin, and seeds from declared or default sitemaps. It parses HTML `href`
links only, never executes JavaScript, and never submits forms. See
[ACTIVE.md](ACTIVE.md).

Screenshots (Phase 5) are implemented by `active.screenshots` through the
`net.browser.Browser` protocol. `net.browser_impl.PlaywrightBrowser` imports
Playwright lazily, runs one in-process browser context per scan, serializes page
operations with a lock, applies a hard `asyncio.wait_for` navigation timeout, and
closes the page, context, browser, and Playwright driver in the scan context's
finally block. Playwright is an optional extra; absence returns the `NoBrowser`
sentinel and the module skips cleanly. Captures are bounded to 5 MiB and emitted
as base64 `document` assets.

Content discovery (Phase 6) is implemented by the eight `fuzz` modules.
`fuzz.discovery` derives seed directories from in-scope `url`
assets (or falls back to the target root), sends `baseline_samples` requests for
random paths per seed, and profiles status, content-type family, length, body
digest, and body tokens. Candidate requests are `GET` only, bounded by candidate
and concurrency caps, and checked by the matcher before the request and by the
shared client on every redirect hop. A candidate that repeats a baseline's
status and body within the length tolerance, or whose token-set Jaccard
similarity meets the threshold, is counted as a soft-404 rather than reported.
Confirmed hits become `url` assets with response metadata. `fuzz.backups` reuses
the same calibration and probe path: it turns each in-scope URL into bounded
sibling backup names, adds a bundled list under the origin and source
directories, classifies hit content from a bounded prefix, and emits `url` assets
with the derived candidate and content kind. `fuzz.params` starts from in-scope
`url` assets (or the target root), records `baseline_samples` stable responses per
endpoint, sends one random control parameter, then probes each bundled or
operator parameter name with a fixed sentinel value. A candidate is reported only
when its response differs from every baseline and from the control and its status
is interesting; names already present on the endpoint are skipped. Candidate URLs
keep the endpoint's existing query string and go through the same matcher and
shared client checks. Confirmed parameters become `GET <url>` `endpoint` assets.
`fuzz.api` probes a bundled or operator list of documentation paths under the same
seeds and calibration, retains a bounded response body, and accepts only JSON or
YAML documents that declare an `openapi` or `swagger` version and a `paths`
mapping. It emits the document as a `url` asset and records each declared
method/path pair as an `endpoint` asset using only the document origin and any
relative server prefix; absolute server URLs are ignored, and no declared
endpoint is requested. `fuzz.vhosts` varies the `Host` header while connecting to
an address the logical target actually resolves to. The shared client pins the
TCP connection to a validated literal but keeps the target URL authoritative for
the scope matcher, rate limiter, `Host` default, and TLS SNI; the guard verifies
the pinned literal is one of the target's resolved addresses. A stable baseline
with the real Host and one random control Host filter default pages, and
confirmed routes become `host` assets. `fuzz.graphql` probes bounded GraphQL
endpoint paths with one read-only `__typename` query, requiring `POST` in the
scope file and a stable random-path baseline per seed. It accepts only
GraphQL-shaped JSON, emits `POST <url>` endpoint assets, and optionally sends one
bounded introspection query per endpoint; introspection results are summarised
for evidence and never used to send application queries. `fuzz.js` collects
script URLs from bounded in-scope pages and direct script assets, fetches each
body once through the shared client with hard byte caps, and applies static
regular expressions to quoted absolute and root-relative references. It never
executes JavaScript, discards static asset and template-route references, checks
every resulting URL against scope, and emits `url` assets with their source
scripts. `fuzz.recursive` reuses the baseline probe path across directory levels:
it probes the wordlist under the current seeds, accepts only directory-like
responses (HTML/text pages or redirects whose last path segment has no dot) as
new seeds, and stops at the depth, directory, and total-candidate caps. See
[FUZZ.md](FUZZ.md).

---

## 10. Concurrency, cancellation, resumption

- One asyncio event loop per scan. CPU-light parsing runs inline; blocking work
  (SQLite writes, file IO, subprocess pipes) runs via `asyncio.to_thread`.
- Global concurrency is an `asyncio.Semaphore`; per-host concurrency is a second
  semaphore keyed by registrable domain. Both are configurable and capped by
  profile.
- Cancellation uses a `CancellationToken` (`asyncio.Event` + reason). SIGINT and
  SIGTERM set it; the scheduler stops dequeueing, gives in-flight tasks a short
  grace period, cancels the rest, flushes the checkpoint, and exits `130`.
  A second SIGINT aborts immediately.
- Every module run is checkpointed: module slug, input digest, completion state,
  and cursor (for paginated providers or brute-force shards).
- `Ctrl-C` never leaves a partially written SQLite transaction: writes are
  transactional and idempotent, deduplication makes re-runs safe.
- Exit codes: `0` success, `1` runtime error, `2` usage/config error,
  `3` authorization/scope denial, `4` completed with partial failures,
  `130` interrupted.

---

## 11. Storage design

SQLite in WAL mode, `foreign_keys=ON`, `busy_timeout=5000`, single writer
connection owned by the storage layer, schema versioned with `PRAGMA user_version`
and forward-only migrations in `src/reconforge/storage/migrations/`.

The authoritative schema is the ordered pair of forward-only migrations
`src/reconforge/storage/migrations/0001_init.sql` and `0002_reporting.sql`
(schema version `2`). `0002_reporting.sql` adds reporting, comparison, and
cleanup indexes without changing table shapes. Implemented tables:

```text
workspaces      scans          module_runs    assets
asset_sources   asset_edges    observations   findings
cache           audit_log      reports
```

Notable columns:

- `scans` stores `profile_json`, `scope_json`, `options_json`, and
  `checkpoint_json`, so resume rebuilds the exact plan and scope used originally.
- `module_runs` is unique per `(scan_id, module)`; a resumed module replaces its
  previous outcome instead of duplicating it.
- `assets` is unique per `(workspace_id, kind, normalized)`.
- `findings` is unique per `(workspace_id, dedupe_key)` and links to an asset by
  `asset_id` when the finding's `asset_key` resolves.
- `audit_log` carries workspace and scan IDs plus decision/reason fields.
- `scans.finished_at` is `NULL` while a scan is runnable or resumable.

Notes:

- Values are stored normalized in `normalized`; the operator-facing form lives
  in `value`, and provider-specific extras in `attributes_json`.
- Every JSON column is encoded with sorted keys, so rows are stable and
  inspectable.
- Scan comparison has no separate tables. Asset deltas are exact per-scan
  observations from `asset_sources`; finding deltas use a documented
  `first_seen`/`last_seen` interval-overlap heuristic because findings do not
  retain per-scan snapshots.
- Reports are stored as files under `<workspace>/reports/` with metadata and
  paths in the `reports` table; rendered bytes are not archived in SQLite.
- Cache entries store redacted provider payloads and never credentials.
- Database file permissions are `0600`; the data directory is `0700`.
- Retention cleanup defaults to preview and deletes only on explicit
  confirmation; `storage.retention_days` is optional and unset by default.
  Cleanup removes terminal scans, assets/findings not seen since the cutoff,
  stale report rows, and expired cache rows, plus report files only inside the
  workspace reports directory. Audit records are never deleted. `VACUUM` is
  opt-in after confirmed cleanup.

---

## 12. External tool integration contract

Optional binaries: Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF, Nuclei.

```python
@dataclass(frozen=True, slots=True)
class ToolSpec:
    binary: str
    min_version: tuple[int, ...]
    version_args: tuple[str, ...]
    capabilities: frozenset[str]
    parser: Callable[[str], Iterable[dict[str, object]]]
```

Rules:

1. Detection at scan start via `shutil.which` plus a bounded version probe;
   results cached for the process and shown by `reconforge doctor --tools`.
   `integrations.tools` is the shared runner; `integrations.adapters` registers
   the seven specs and parsers, and `ExecutionContext.tools` exposes the runner
   to modules.
2. Missing tool = capability skipped with a clear note, never an error, unless
   the operator explicitly requested `--require-tool`.
3. Execution uses `asyncio.create_subprocess_exec(*argv)` with `shell=False`,
   an explicit timeout, a minimal environment, a temporary working directory,
   and a kill on cancellation. stdout/stderr are capped.
4. Prefer structured output (JSONL where available). Parsers validate types and
   re-check scope; malformed lines are counted and skipped, not fatal.
5. Tool invocations are logged to the audit log with argv (minus secrets), exit
   code, duration, and output counts.
6. Native implementations remain the default; tools are accelerators, not
   requirements. A tool failure never fails the native pipeline.
7. Licences differ (see `docs/THIRD_PARTY.md`). Binaries are invoked as separate
   processes and are never bundled, linked, or redistributed by ReconForge.

---

## 13. Plugin architecture

- Built-in modules live in `reconforge.modules.*` and are registered statically.
- External plugins declare an entry point in group `reconforge.modules`:

```toml
[project.entry-points."reconforge.modules"]
my_module = "my_package.module:MyModule"
```

- A plugin manifest requires `api_version`, `module_class`, `min_reconforge`,
  `permissions` (network, filesystem, subprocess), and `author`.
- Plugins are **disabled by default**. Enabling requires either a config
  allowlist entry with the package's SHA-256 digest or `--allow-plugin <name>`
  for the current run. The digest and decision are audit-logged.
- Loading validates the API version and `BaseModule` contract before execution.
  Missing metadata, duplicate slugs, or unknown permissions cause refusal.
  `plugins.manifest` parses manifests and compatibility; `plugins.loader`
  inspects entry-point metadata, computes the distribution digest before import,
  enforces trust, and returns loaded plugins plus typed refusals. `scan` records
  `plugin.loaded`/`plugin.refused` audit events and registers trusted modules
  through `default_registry(extra_modules=...)`. See `docs/PLUGINS.md`.
- In-process execution is documented as fully trusted code. Process isolation
  and resource limits are future work, not implied guarantees.
- ReconForge never downloads, installs, or auto-updates plugins.

---

## 14. Configuration and profiles

### Precedence (highest first)

1. CLI flags
2. Environment variables (`RECONFORGE_*`; secrets only)
3. Workspace config (`<data>/workspaces/<slug>/workspace.yml`)
4. User config (`$XDG_CONFIG_HOME/reconforge/config.yml`)
5. Built-in defaults

`RECONFORGE_CONFIG` overrides the user config path; `RECONFORGE_DATA_DIR`
overrides the data directory. Workspace scope is separate from configuration and
cannot be overridden by a generic config key. The workspace config layer may not
change `storage.data_dir` or `storage.db_name`, because those paths identify the
database that stores the workspace index.

### Default locations (XDG)

| Purpose | Path |
| --- | --- |
| Config | `${XDG_CONFIG_HOME:-~/.config}/reconforge/config.yml` |
| Data | `${XDG_DATA_HOME:-~/.local/share}/reconforge/` |
| Database | `<data>/reconforge.db` |
| Workspaces | `<data>/workspaces/<slug>/` (documents and `reports/`) |
| Cache | `${XDG_CACHE_HOME:-~/.cache}/reconforge/` |
| Logs / audit | `${XDG_STATE_HOME:-~/.local/state}/reconforge/` |

### Built-in profiles

| Profile | Modules | Network posture |
| --- | --- | --- |
| `passive` | passive + osint only | low rate, no active requests to target |
| `safe` | passive modules + `subdomain.passive` + `subdomain.merge` | 2 rps, no brute force |
| `standard` | safe coverage + DNS brute force + active checks | 5 rps, concurrency 8 |
| `deep` | standard + fuzzing + recursion | explicit opt-in, higher caps still bounded |

Profiles are data, not code: a YAML mapping of module slugs, options, and limit
overrides. Custom profiles may add modules but can only *lower* hard safety caps
defined in code.

### Secrets

API keys come from environment variables or an optional OS keyring. They are
wrapped in a redacting type that renders as `***` in logs, config dumps, and
reports. No secret is ever written to SQLite, reports, or the audit log.

---

## 15. Logging and audit

Two distinct streams:

- **Operational log** (`logging` + Rich handler): human-facing progress and
  diagnostics. Levels configurable; `--verbose` and `--debug` increase detail.
  Logs redact URLs' query strings when they contain likely secrets and always
  redact authorization headers.
- **Audit log** (append-only JSONL in the state directory, plus the
  `audit_log` table): authorization confirmations, scope denials, redirect
  rejections, external tool executions, plugin trust decisions, config changes,
  report generation/comparison (`report.generated`, `report.compared`), workspace
  cleanup previews/applies (`workspace.cleanup`), and workspace deletions.
  Records are timestamped in UTC, include the scan ID, and never contain secrets
  or full response bodies.

Log records use `reconforge.<component>` loggers and key/value extras rather than
string interpolation, so they remain machine-parseable.

---

## 16. Reporting

`reporting.builder` reads from storage through the async `Storage` facade only
and produces an immutable `ReportDocument` (`kind: "reconforge.report"`,
`schema_version: 1`) with workspace metadata, authorization and scope rules, the
headline scan and module runs, methodology, summary counts, capped asset and
finding listings, limitations, tool versions, and an appendix. Reading is
paginated (`page_size = 500`) and capped (`max_assets = 10000`,
`max_findings = 5000`); truncation is recorded in totals, flags, and limitations.
Builder defaults to the latest scan, accepts an explicit `scan_id`, and never
mutates scan state.

Before the document is built, every dynamic string, mapping value, and URL query
parameter passes through `reporting.redact`: control characters and ANSI escapes
are stripped, credential-shaped values and sensitive keys/query parameters become
`***`, and strings are bounded to 4096 characters.

Renderers are pure functions over the document:

| Renderer | Notes |
| --- | --- |
| JSON | Versioned schema (`schema_version: 1`), stable ordering, ISO-8601 UTC timestamps |
| Markdown | Summary tables, findings grouped by severity, scope and limitations; escapes table-breaking characters and embeds no raw HTML |
| HTML | Jinja2 with autoescaping and strict undefined values, no remote assets or scripts, self-contained CSS, restrictive CSP meta tag |
| CSV | One row per asset/finding, UTF-8 BOM optional, prefixes formula-leading cells including leading-whitespace/control variants |

All reports include an authorization statement, the scope digest, scan profile,
tool versions, and a "limitations" section so results are not over-interpreted.
The CLI writes files atomically with mode `0600` (refusing overwrite without
`--force`), records metadata in `reports`, and audits `report.generated`.
Streaming to stdout leaves no report row.

`reporting.comparison` produces a deterministic `ComparisonDocument`
(`kind: "reconforge.comparison"`, `schema_version: 1`) with no `generated_at`
field. It renders JSON and Markdown, is redacted, caps its item lists, and
classifies assets and findings as new/resolved/persistent. Asset deltas use exact
`asset_sources` observations; finding deltas are heuristic interval-overlap
matches. PDF is a future optional extra and must not add a mandatory dependency.

---

## 17. Error taxonomy

```text
ReconForgeError
├── ConfigError            # invalid/missing configuration
├── ValidationError        # invalid operator input
├── ScopeError
│   ├── AuthorizationRequired
│   ├── ScopeViolation     # target/redirect/IP outside allowlist
│   └── UnresolvableTarget
├── NetworkError
│   ├── RequestTimeout
│   └── TLSError
├── ProviderError
│   ├── ProviderRateLimited
│   ├── ProviderUnauthorized
│   └── ProviderMalformedResponse
├── ToolError
│   ├── ToolNotFound
│   ├── ToolExecutionError
│   └── ToolParseError
├── StorageError
│   └── MigrationError
├── WorkspaceError
│   ├── WorkspaceNotFound
│   └── WorkspaceExists
├── ScanError
│   ├── ScanNotFound
│   └── ScanStateError
├── ProfileError
├── AuditError
├── ReportError
├── PluginError
└── ScanCancelled
```

Rules: catch at module boundaries into `ModuleResult.errors`; catch at CLI
boundary to render a message and set an exit code; never catch `BaseException`
except for cancellation bookkeeping; never swallow without logging.

---

## 18. Testing strategy

| Layer | Approach |
| --- | --- |
| Domain models | Pure unit tests for normalization, dedupe keys, validation |
| Scope | Table-driven allow/deny cases, CIDR boundaries, IDNA, redirect and rebinding cases |
| Config | Precedence matrix, schema validation errors, secret redaction |
| Network | `respx` mocks, fake resolver, timeout/retry tests, no real sockets |
| Storage | Temporary SQLite, migration tests, dedupe/upsert, checkpoint round-trips |
| Modules | Fixture-driven parsers (frozen JSON/HTML/XML), error paths, no live APIs |
| Engine | Integration test: plan → run fake modules → persist → report |
| Reporting | Golden-file snapshots for JSON/Markdown/HTML/CSV |
| CLI | CliRunner tests for exit codes, `--json` cleanliness, authorization gate |
| External tools | Fake executables in a temp `PATH`; skip when absent legally |
| Live network | Marked `network`, opt-in, never in CI |

Contract test: every registered module must declare non-empty metadata, a
unique slug, a config dataclass, and must pass a scope-denial test proving it
cannot reach the network outside scope.

---

## 19. Proposed directory structure

Files are created only when they contain working, tested code. Directories shown
without a phase note are part of the design, not empty placeholders.

```text
reconforge/
├── AGENTS.md
├── LICENSE
├── README.md
├── pyproject.toml
├── .gitignore
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ROADMAP.md
│   ├── SECURITY.md
│   ├── THIRD_PARTY.md
│   ├── CLI.md                    # Phase 1
│   ├── CONFIGURATION.md          # Phase 1
│   ├── PASSIVE.md                # Phase 3 passive modules and providers
│   └── PLUGINS.md                # Phase 9
├── src/
│   └── reconforge/
│       ├── __init__.py           # __version__ only
│       ├── py.typed
│       ├── cli/                  # Phase 1-2
│       │   ├── main.py           # Typer app, global options, exit codes
│       │   ├── state.py          # CLI options, config load, workspace service
│       │   ├── render.py         # Rich tables, progress, summary panels
│       │   └── commands/
│       │       ├── scan.py           # implemented in Phase 3
│       │       ├── report.py         # implemented in Phase 8
│       │       ├── passive.py / active.py / subdomains.py             # planned
│       │       ├── osint.py / fuzz.py                                 # planned
│       │       └── config.py / doctor.py / version.py / workspace.py
│       ├── core/                 # Phase 1-2
│       │   ├── context.py        # ExecutionContext, sink protocol
│       │   ├── engine.py         # plan, execute, persist, checkpoint
│       │   ├── scheduler.py      # semaphores, retries, cancellation
│       │   ├── registry.py       # module discovery + contract validation
│       │   ├── profiles.py       # built-in and custom scan profiles
│       │   ├── workspaces.py     # workspace service and document IO
│       │   ├── cancellation.py
│       │   ├── ids.py / time.py
│       │   └── errors.py
│       ├── config/               # Phase 1
│       │   ├── defaults.py
│       │   ├── loader.py         # precedence merge, env, paths
│       │   └── schema.py         # typed dataclasses + validators
│       ├── scope/                # Phase 1
│       │   ├── models.py         # ScopeSpec, ScopeDecision, reasons
│       │   ├── matcher.py        # domain/CIDR/port/method matching
│       │   ├── resolver.py       # DNS validation, rebinding guard
│       │   └── guard.py          # facade used by clients and tools
│       ├── net/                  # Phase 1
│       │   ├── client.py         # HTTPX client factory
│       │   ├── dns.py            # cached async resolver
│       │   ├── ports.py          # bounded TCP connect probes (Phase 5)
│       │   ├── tls.py            # handshake-only TLS inspection (Phase 5)
│       │   ├── browser.py         # Browser protocol and NoBrowser sentinel (Phase 5)
│       │   ├── browser_impl.py    # lazy Playwright adapter (Phase 5)
│       │   ├── ratelimit.py      # token buckets
│       │   └── useragent.py
│       ├── models/               # Phase 1
│       │   ├── assets.py
│       │   ├── findings.py
│       │   ├── results.py
│       │   └── enums.py
│       ├── modules/              # Phase 3+
│       │   ├── base.py
│       │   ├── builtins.py       # built-in module catalogue
│       │   ├── passive/          # dns_records.py, dnssec.py, mail.py,
│       │   │                     # certificates.py, wayback.py, rdap.py,
│       │   │                     # ptr.py, asn.py, ip_intel.py, emails.py,
│       │   │                     # tech.py
│       │   ├── subdomains/       # passive.py, bruteforce.py, merge.py,
│       │   │                     # alive.py, _shared.py
│       │   ├── active/           # ports.py, services.py, http.py, tls.py,
│       │   │                     # headers.py, tech.py, methods.py, crawl.py,
│       │   │                     # screenshots.py
│       │   ├── fuzz/             # discovery.py, backups.py, params.py,
│       │   │                     # api.py, vhosts.py, graphql.py,
│       │   │                     # javascript.py, recursive.py, _shared.py
│       │   │                     # (Phase 6)
│       │   ├── osint/            # github.py, cloud.py, company.py,
│       │   │                     # documents.py, historical.py, buckets.py
│       │   │                     # (Phase 7)
│       │   └── vuln/             # cve.py, nuclei.py, config.py (Phase 7)
│       ├── providers/            # Phase 3, extended in Phase 7
│       │   ├── http.py           # allowlisted provider transport
│       │   ├── cache.py          # memory/null/SQLite TTL caches
│       │   ├── runtime.py        # transport + cache + settings + secrets bundle
│       │   ├── base.py           # JsonProvider helper
│       │   ├── crtsh.py / wayback.py / rdap.py / ipwhois.py
│       │   ├── github.py         # public GitHub repository search (Phase 7)
│       │   ├── nvd.py            # public NVD CVE search & lookup (Phase 7)
│       ├── integrations/         # Phase 9 (contract stubs land with each module)
│       │   ├── tools.py          # ToolRunner, detection, safe subprocess
│       │   ├── subfinder.py / amass.py / httpx_tool.py / nmap.py
│       │   └── naabu.py / ffuf.py / nuclei.py
│       ├── storage/              # Phase 2
│       │   ├── database.py       # connection, pragmas, migrations
│       │   ├── records.py        # typed row conversion and JSON encoding
│       │   ├── repositories.py   # SQL helpers (caller owns transactions)
│       │   ├── storage.py        # async facade over to_thread
│       │   ├── retention.py      # cleanup planning and database deletes
│       │   ├── migrations/0001_init.sql
│       │   ├── migrations/0002_reporting.sql
│       │   └── audit.py          # append-only JSONL audit trail
│       ├── reporting/            # Phase 8
│       │   ├── document.py       # immutable versioned report model
│       │   ├── redact.py         # secret sanitization and string bounds
│       │   ├── builder.py
│       │   ├── json_report.py / markdown_report.py / html_report.py
│       │   ├── csv_export.py
│       │   ├── comparison.py     # deterministic scan comparison
│       │   ├── output.py         # atomic 0600 writer
│       │   └── templates/
│       ├── plugins/              # Phase 9
│       │   ├── loader.py
│       │   ├── manifest.py
│       │   └── trust.py
│       ├── data/                 # static data (e.g. curated wordlists index)
│       └── wordlists/            # built-in subdomains.txt, paths.txt, backups.txt,
│                                 # params.txt, api.txt, vhosts.txt, and graphql.txt
└── tests/
    ├── support.py                # deterministic fakes and builders
    ├── test_*.py                 # unit and workflow tests (flat layout)
    └── fixtures/                 # frozen provider responses, fake tools
```

---

## 20. Design decisions (ADRs)

**D1 — Python 3.12+, `src/` layout, setuptools.**
Modern typing and asyncio features, clear import isolation, and packaging that
works with pip, pipx, and distro tooling. *Trade-off:* older distros need a
newer Python; documented explicitly.

**D2 — Typer + Rich, no TUI.**
Typer gives a testable, typed CLI; Rich gives readable tables and progress.
A full-screen TUI would add complexity and break pipe-friendly usage.

**D3 — asyncio as the only concurrency model.**
One event loop, semaphores for bounds, `to_thread` for blocking libraries.
*Trade-off:* a single slow CPU-bound parser can stall the loop; parsers are
bounded and moved to threads if profiling shows a problem.

**D4 — SQLite with hand-written SQL, no ORM.**
The schema is small, queries are explicit, and migrations stay auditable.
WAL gives concurrent reads while a single writer serializes writes.

**D5 — Dataclasses instead of Pydantic.**
Keeps the dependency surface small and avoids runtime model magic. Validation is
explicit in `config/schema.py` with precise error messages. Revisit only if
schema complexity grows substantially.

**D6 — Scope is compiled and immutable.**
Scope is parsed once into a matcher with a digest. Every request and redirect
hop is re-checked. Discovered assets never expand scope automatically.

**D7 — Assets and findings are separate.**
An asset is what exists; a finding is what it means. This keeps deduplication
stable and lets reporting evolve without changing collection code.

**D8 — Engine persists; modules return.**
Modules stay testable and side-effect free. A streaming sink exists only for
long scans, keeping memory bounded without giving modules DB access.

**D9 — External tools are optional accelerators.**
Native implementations define the baseline; tools are detected at runtime and
invoked safely. No hard dependency, no bundled binaries, no licence mixing.

**D10 — Plugins are opt-in and trust-verified.**
Entry points plus digest allowlisting. In-process execution is explicitly
documented as trusted code. Isolation is future work.

**D11 — Conservative, auditable defaults.**
Low rates, bounded concurrency, GET/HEAD only, private ranges denied, manual
redirect validation, explicit authorization confirmation.

**D12 — Reports are data-first.**
A versioned document model with pure renderers. JSON is the source of truth for
integrations; HTML/Markdown/CSV are views.

**D13 — Free-tier discipline.**
Cache provider responses with TTL, respect quotas, no telemetry, no required
accounts. Optional keys come from env or keyring only.

**D14 — Linux/POSIX first.**
Paths follow XDG, signals drive cancellation, subprocess handling assumes
POSIX process groups. Windows is not a supported target for v1.

---

## 21. Open questions (to resolve before their phase)

1. **Public suffix handling** — resolved in Phase 1: `tldextract` is used with
   its bundled PSL snapshot (`cache_dir=None`, no runtime fetch) so scope
   decisions are deterministic and offline.
2. **HTTP/2** — enable by default for fingerprint fidelity or keep HTTP/1.1 to
   minimize dependencies? Decide in Phase 5.
3. **Playwright isolation** — resolved in Phase 5: one in-process browser context
   per scan, created lazily, serialized with a lock and closed by the scan context.
4. **Plugin isolation** — document in-process trust for 1.0, or invest in
   subprocess sandboxing? Decide in Phase 9.
5. **Report storage** — resolved in Phase 8: rendered report bytes stay as files
   under `<workspace>/reports/`; SQLite stores only report metadata and paths.
   Comparison reads `asset_sources` and finding timestamps rather than archived
   report bodies.
6. **Data retention** — resolved in Phase 8: default retention is unset (keep
   until deleted); `storage.retention_days` supplies an optional cutoff;
   cleanup previews unless explicitly confirmed, removes report files only inside
   `<workspace>/reports/`, never deletes audit records, and runs `VACUUM` only
   when requested. Deletion is normal SQLite/file removal, not secure erasure.
