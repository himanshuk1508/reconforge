# Fuzzing and Content Discovery

Phase 6 discovers hidden paths and files on authorized web targets with low
false-positive rates. Like any active phase, every module requires a confirmed
scope file and the `--authorized` CLI flag, and every request is re-checked by
the scope guard.

Phase 6 is **complete**. `fuzz.discovery`, `fuzz.backups`, `fuzz.params`,
`fuzz.api`, `fuzz.vhosts`, `fuzz.graphql`, `fuzz.js`, and `fuzz.recursive` are
implemented. No fuzzing module executes JavaScript or sends a state-changing
request outside an explicitly allowed method.

| Slug | Name | Target traffic | Status |
| --- | --- | --- | --- |
| `fuzz.discovery` | Directory and file discovery | Bounded, scope-checked `GET` requests plus random baseline requests | Implemented |
| `fuzz.backups` | Backup-file discovery | Bounded, scope-checked `GET` requests derived from in-scope URLs | Implemented |
| `fuzz.params` | Parameter discovery | Baseline, random control, and one `GET` per candidate name | Implemented |
| `fuzz.api` | API and schema discovery | Bounded `GET` requests for documentation paths | Implemented |
| `fuzz.vhosts` | Virtual-host discovery | Bounded `GET` requests with varying `Host` headers pinned to a validated address | Implemented |
| `fuzz.graphql` | GraphQL endpoint discovery | One read-only `POST` per candidate, plus opt-in schema introspection | Implemented |
| `fuzz.js` | JavaScript endpoint extraction | Bounded `GET` requests for pages and scripts; no JavaScript execution | Implemented |
| `fuzz.recursive` | Recursive directory discovery | Bounded wordlist probing across capped directory levels | Implemented |

---

## `fuzz.discovery`

A bounded directory and file discovery pass with per-seed soft-404 calibration.
It seeds from the in-scope `url` assets emitted by `active.http` (and other
earlier modules), fuzzing the directory each URL belongs to. When no URL assets
exist, it falls back to the root of the target and of earlier in-scope hosts.

For each seed it:

1. Sends `baseline_samples` requests for random, high-entropy paths.
2. Profiles each baseline response: status, content-type family, body length,
   body digest, and the set of lowercase alphanumeric body tokens.
3. Requests every candidate path with `GET`, bounded by `max_candidates` and
   `concurrency`.
4. Classifies each response:
   - non-2xx/3xx and not `401`/`403` is counted as not found;
   - a response that matches a baseline status, similar length, and either an
     identical body digest or a token-set Jaccard similarity at or above
     `similarity_threshold` is counted as a soft-404;
   - everything else is a discovery and emits a `url` asset.
5. Applies `max_redirects` to candidate requests. Redirect hops are checked by
   the shared client exactly like any other active request.

Only `GET` is sent. If the scope file does not allow `GET`, the module skips
instead of downgrading or substituting another method.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator wordlist; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled path list. |
| `extensions` | `()` | 0–10 entries | Extensions appended to every word (`php` adds `word.php`). |
| `max_candidates` | `500` | 1–20000 | Candidate paths generated per seed. |
| `max_seeds` | `3` | 1–20 | Seed directories fuzzed per run. |
| `concurrency` | `5` | 1–25 | Concurrent candidate requests. |
| `baseline_samples` | `3` | 2–5 | Random baseline requests per seed. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that marks a soft-404. |
| `max_redirects` | `0` | 0–5 | Redirect hops followed for candidate requests. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |

At least one of `include_bundled` or `wordlist` must be enabled. The bundled
list lives at `src/reconforge/wordlists/paths.txt` and contains common admin,
API, documentation, configuration, and backup paths. Lines starting with `#`
are ignored. A wordlist entry is normalised to a relative path; absolute paths,
traversal segments, query strings, and characters outside the URL path set are
discarded.

Candidate generation order is the wordlist order, one plain word followed by its
extension variants. When `max_candidates` truncates the generated set, the
module records `truncated` in its metrics and notes.

### Scope behaviour

- Seeds come only from in-scope URL assets or from scope-allowed schemes and
  candidate hosts.
- Every candidate URL is checked by the matcher before the request and again by
  the shared HTTP client, including redirect hops.
- A blocked URL becomes a module error; other candidates continue, and the
  result is `partial`.
- Resolved addresses are validated by the guard before any connection, so a
  hostname that resolves outside scope fails closed.

### Metrics and findings

The module records `seeds`, `baseline_requests`, `candidates`, `requests`,
`discovered`, `soft_404`, `not_found`, `failed`, `errors`, and `truncated`.
Baseline failures and skipped seeds are reported in notes rather than metrics.

Each discovery emits a `url` asset with `source: fuzz.discovery`, the response
status, content type, length, body SHA-256, seed, final URL, redirect count,
elapsed time, and `soft_404: false`. When there is at least one hit, the module
emits one info-severity `fuzz.discovery` finding with a bounded sample of hits.

### Example

```yaml
version: 1
name: lab-discovery
description: Discover paths on an authorized lab target.
modules: [fuzz.discovery]
options:
  fuzz.discovery:
    wordlist: /home/operator/paths.txt
    include_bundled: true
    extensions: [php, bak]
    max_candidates: 200
    max_seeds: 2
    concurrency: 4
    baseline_samples: 3
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-discovery.yml --authorized
```

To run discovery after the active probes have produced URL assets:

```bash
reconforge scan example.com -m active.ports -m active.services -m active.http -m fuzz.discovery --authorized
```

---

## `fuzz.backups`

A bounded backup-file and source-disclosure pass. Instead of trying every
possible name, it derives a small candidate set from the in-scope URL assets
emitted by earlier modules:

1. Every in-scope `url` asset contributes sibling names. For
   `https://example.com/app/index.php`, the default suffixes produce
   `index.php.bak`, `index.bak`, `index.php.old`, `index.old`, and so on.
2. The bundled backup list is applied under the origin root and under each
   source directory, covering common archives (`backup.zip`, `site.tar.gz`),
   database dumps (`db.sql`, `dump.sql`), and exposed configuration
   (`.env`, `.git/HEAD`, `web.config.bak`).
3. Candidate generation stops at `max_candidates`. If no URL assets exist, the
   module probes the bundled or operator list under the target root instead.

Each seed is calibrated with random baseline requests, exactly like
`fuzz.discovery`. Candidates that repeat the calibrated catch-all response are
counted as soft-404s. Confirmed hits are classified from a bounded body prefix
(`zip`, `gzip`, `tar`, `7z`, `rar`, `sqlite`, `sql`, `php`, `env`, `html`,
`text`, `structured`, or `binary`) and emitted as `url` assets. Only `GET` is
sent; the module skips when the scope file does not allow it.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator backup list; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled backup list. |
| `suffixes` | `.bak`, `.old`, `.orig`, `.save`, `.tmp`, `.copy`, `~` | 0–12 entries | Sibling suffixes applied to each source filename and stem. |
| `max_candidates` | `300` | 1–20000 | Candidate seed/path pairs generated per run. |
| `max_sources` | `5` | 1–25 | In-scope URL assets used to derive candidates. |
| `concurrency` | `5` | 1–25 | Concurrent candidate requests. |
| `baseline_samples` | `3` | 2–5 | Random baseline requests per seed. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that marks a soft-404. |
| `max_redirects` | `0` | 0–5 | Redirect hops followed for candidate requests. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |

Suffixes may be written with or without a leading dot (`bak` becomes `.bak`);
`~` is kept for editor backup files. At least one of `include_bundled` or
`wordlist` must be enabled. The bundled list lives at
`src/reconforge/wordlists/backups.txt`.

### Metrics and findings

The module records `sources`, `seeds`, `baseline_requests`, `candidates`,
`requests`, `discovered`, `soft_404`, `not_found`, `failed`, `errors`, and
`truncated`. Each hit emits a `url` asset with `source: fuzz.backups`, response
metadata, the derived candidate, `content_kind`, and `soft_404: false`. When
there is at least one hit, it emits one medium-severity, medium-confidence
`fuzz.backups` finding with a bounded sample of URLs and content kinds. The body
prefix is only a classifier: the finding tells the operator to review the
content before treating it as an exposed backup.

### Example

```yaml
version: 1
name: lab-backups
description: Look for backup files around known lab URLs.
modules: [fuzz.backups]
options:
  fuzz.backups:
    include_bundled: true
    suffixes: [bak, old, ~]
    max_candidates: 200
    max_sources: 5
    concurrency: 4
    baseline_samples: 3
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-backups.yml --authorized
```

---

## `fuzz.params`

A bounded query-parameter discovery pass over in-scope endpoints. It starts from
the `url` assets emitted by `active.http` (or the target root when none exist)
and, for each endpoint:

1. Sends `baseline_samples` identical requests and requires the profiles to be
   stable. An endpoint with a changing baseline is skipped rather than producing
   false positives.
2. Sends one random control parameter (`reconforge-<random>`) with the sentinel
   value. A page that changes for any query string therefore matches the control.
3. Sends one `GET` per bundled or operator parameter name with the same sentinel
   value, preserving any query string already on the endpoint.
4. Reports a parameter only when the response has an interesting status and
   differs from every baseline and the control. Parameters already present on
   the endpoint are skipped.

Only `GET` is sent, and the module skips when the scope file does not allow it.
Candidate URLs are checked by the matcher before each request and by the shared
client on every redirect hop. The sentinel value never contains control
characters and is capped at 64 characters.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator parameter list; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled parameter list. |
| `value` | `reconforge` | 1–64 characters | Sentinel value appended to every candidate parameter. |
| `max_endpoints` | `5` | 1–25 | In-scope endpoints probed per run. |
| `max_params` | `100` | 1–10000 | Parameter names probed per endpoint. |
| `concurrency` | `5` | 1–25 | Concurrent requests. |
| `baseline_samples` | `2` | 2–5 | Identical baseline requests per endpoint. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that treats a response as unchanged. |
| `max_redirects` | `0` | 0–5 | Redirect hops followed for control and candidate requests. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |

At least one of `include_bundled` or `wordlist` must be enabled. The bundled list
lives at `src/reconforge/wordlists/params.txt` and contains common pagination,
search, redirect, format, view, and debug names. Parameter names may contain
letters, digits, dots, hyphens, underscores, and brackets; entries longer than
64 characters or containing whitespace are discarded. Existing query strings
longer than 2048 characters cause the endpoint to be skipped.

### Metrics and findings

The module records `endpoints`, `analyzed_endpoints`, `baseline_requests`,
`baseline_failures`, `control_requests`, `candidates`, `requests`, `discovered`,
`unchanged`, `failed`, `unstable`, `skipped`, and `errors`. Each hit emits a
`GET <url>` `endpoint` asset with `source: fuzz.params`, the base endpoint, the
parameter name and sentinel value, and response metadata. When there is at least
one hit, it emits one info-severity, medium-confidence `fuzz.params` finding with
a bounded sample of endpoints and parameters.

### Example

```yaml
version: 1
name: lab-params
description: Discover query parameters on known lab endpoints.
modules: [fuzz.params]
options:
  fuzz.params:
    include_bundled: true
    value: reconforge
    max_endpoints: 3
    max_params: 50
    concurrency: 4
    baseline_samples: 2
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-params.yml --authorized
```

---

## `fuzz.api`

A bounded pass for exposed OpenAPI and Swagger documents. It probes the bundled
or operator list under in-scope seed directories derived from URL assets (or the
target root), using the same random baseline calibration as the other fuzz
modules. A candidate is accepted only when:

1. its status is interesting and it does not match a calibrated soft-404;
2. its body is UTF-8 and parses as JSON or YAML;
3. the top-level object declares an `openapi` or `swagger` version and a `paths`
   mapping.

The module records the document as a `url` asset and emits one `endpoint` asset
per declared method/path pair. It never sends a request to a declared endpoint.
Only standard HTTP methods are recorded, path traversal segments and query
strings are rejected, and only relative server prefixes (`/api/v1`) are applied;
absolute `servers` URLs are ignored so the module cannot invent an out-of-scope
host. Path templates such as `/users/{id}` are recorded as written. Hosts and
ports are re-checked against scope before an endpoint asset is created.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator document-path list; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled API document list. |
| `max_candidates` | `100` | 1–20000 | Seed/path candidate pairs probed per run. |
| `max_seeds` | `3` | 1–20 | Seed directories probed per run. |
| `max_endpoints` | `250` | 1–10000 | Declared endpoint assets recorded per run. |
| `concurrency` | `5` | 1–25 | Concurrent document requests. |
| `baseline_samples` | `3` | 2–5 | Random baseline requests per seed. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that marks a soft-404. |
| `max_redirects` | `0` | 0–5 | Redirect hops followed for document requests. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |
| `max_document_bytes` | `524288` | 4096–4194304 | Response bytes retained and parsed per document. |

At least one of `include_bundled` or `wordlist` must be enabled. The bundled list
lives at `src/reconforge/wordlists/api.txt` and covers common Swagger, OpenAPI,
`v2/api-docs`, `v3/api-docs`, and documentation-directory locations. Responses
larger than `max_document_bytes` are counted as oversized and not parsed.

### Metrics and findings

The module records `seeds`, `baseline_requests`, `baseline_failures`,
`candidates`, `requests`, `documents`, `endpoints`, `soft_404`, `not_found`,
`invalid`, `oversized`, `failed`, `skipped_seeds`, `skipped_endpoints`, `errors`,
and `truncated`. Each document emits a `url` asset with `source: fuzz.api`, the
document kind and version, title, endpoint count, and response metadata. Each
declared endpoint emits a `METHOD URL` `endpoint` asset with the document URL,
path, and base path. When at least one document is found, the module emits one
info-severity, high-confidence `fuzz.api` finding. The finding states that no
declared endpoint was requested.

### Example

```yaml
version: 1
name: lab-api
description: Look for API documentation on an authorized lab target.
modules: [fuzz.api]
options:
  fuzz.api:
    include_bundled: true
    max_candidates: 50
    max_seeds: 2
    max_endpoints: 100
    concurrency: 4
    baseline_samples: 3
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-api.yml --authorized
```

---

## `fuzz.graphql`

A bounded GraphQL endpoint pass. It requires `POST` in the scope file because
GraphQL detection sends a JSON request body; only read-only operations are sent,
and the scope matcher plus shared client re-check every request. The module seeds
from in-scope `url` assets (probing the directory each URL belongs to) or the
target root, then tries a bundled or operator list of endpoint paths.

For each seed it records `baseline_samples` `POST` responses to random paths
using the same detection query, and proceeds only when the baseline is stable.
Each candidate then receives one read-only `{ __typename }` query. A response is
accepted only when:

1. its status is 2xx or 400 (a common status for GraphQL errors);
2. it differs from the calibrated baseline;
3. it is GraphQL-shaped: a JSON `data` object with a non-empty `__typename`, a
   GraphQL response media type, or a structured `errors` array that names
   GraphQL, introspection, or an unknown query field.

Unrelated JSON, HTML pages, oversized bodies, and catch-all responses are
rejected. Confirmed endpoints become `POST <url>` `endpoint` assets. No mutation,
query field, or argument is invoked.

### Introspection

Schema introspection is opt-in (`introspect: true`). When enabled, the module
sends the bounded `ReconForgeIntrospection` query once per detected endpoint,
capped by `max_introspections`, and records the query, mutation, and subscription
type names, type and directive counts, and up to `max_types` type names. The
schema is never used to build or send application queries. A server that refuses
introspection is recorded as `disabled`; an unreadable response is `invalid`.
Redirects are not followed by default.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator endpoint paths; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled GraphQL path list. |
| `max_candidates` | `50` | 1–20000 | Seed/path pairs probed in total. |
| `max_seeds` | `3` | 1–20 | In-scope seed directories probed. |
| `max_introspections` | `10` | 1–50 | Detected endpoints introspected when enabled. |
| `concurrency` | `5` | 1–25 | Concurrent requests. |
| `baseline_samples` | `2` | 2–5 | Random-path `POST` baselines per seed. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that treats a response as unchanged. |
| `introspect` | `false` | boolean | Send one safe introspection query per detected endpoint. |
| `max_types` | `200` | 1–2000 | Type names retained from an introspection response. |
| `max_redirects` | `0` | 0–3 | Redirects followed for a candidate request. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |
| `max_document_bytes` | `524288` | 4096–4194304 | Body bytes parsed as GraphQL JSON. |

At least one of `include_bundled` or `wordlist` must be enabled. The bundled list
lives at `src/reconforge/wordlists/graphql.txt`. Lines starting with `#` are
ignored, and entries are normalised to safe relative paths under each seed.

### Metrics and findings

The module records `seeds`, `baseline_requests`, `baseline_failures`,
`candidates`, `requests`, `detected`, `soft_404`, `not_found`, `invalid`,
`oversized`, `failed`, `unstable`, `skipped_seeds`, `introspection_requests`,
`introspection_failed`, `introspected`, `introspection_disabled`,
`introspection_invalid`, `introspections_truncated`, `errors`, and `truncated`.
Each endpoint emits one `endpoint` asset with `source: fuzz.graphql`,
`method: POST`, `graphql: true`, the detection evidence and `__typename` value,
response metadata, and an `introspection` state. When at least one endpoint is
found, the module emits one `fuzz.graphql` finding with `info` severity and high
confidence. Its evidence lists the endpoints and the bounded introspection
summary. Detection is an observation, not proof of a vulnerability.

### Example

```yaml
version: 1
name: lab-graphql
description: Detect and cautiously introspect an authorized GraphQL endpoint.
modules: [fuzz.graphql]
options:
  fuzz.graphql:
    include_bundled: true
    max_candidates: 20
    max_seeds: 1
    concurrency: 2
    introspect: true
    max_types: 100
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-graphql.yml --authorized
```

The scope file must include `POST` in `allow.methods`, and `--authorized` is
mandatory. When `POST` is absent the module skips without sending a request.

---

## `fuzz.js`

A static-analysis pass that never executes JavaScript. It seeds from the in-scope
`url` assets inside the target tree. URLs whose path ends in `.js`/`.mjs` or whose
content type advertises JavaScript are fetched directly; every other page is
fetched once and parsed for external `<script src>` references and bounded inline
`<script>` blocks. When no URL assets exist, collection starts at the target root.

Reference extraction applies bounded regular expressions to the script text and
accepts only quoted absolute URLs and root-relative paths. The following are
discarded:

- static media and asset suffixes (`.png`, `.css`, `.woff2`, `.zip`, `.map`, and
  similar) and common static prefixes (`/static/js/`, `/_next/static/`, `/dist/`);
- template expressions and traversals containing `{`, `}`, `${`, `..`, or `\`;
- parameterised route segments that start with `:`;
- references outside the authorized scope.

Confirmed references become `url` assets with `source: fuzz.js`,
`from_javascript: true`, `endpoint_reference: true`, the script they came from,
and up to ten source scripts. The module never evaluates, transforms, or executes
script content, and it never submits a form or sends a non-`GET` request.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_pages` | `5` | 1–25 | In-scope pages parsed for script references. |
| `max_scripts` | `25` | 1–200 | Distinct script bodies fetched and parsed. |
| `max_extracted` | `500` | 1–10000 | Endpoint references retained per run. |
| `max_script_bytes` | `1048576` | 4096–4194304 | Script bytes read per body. |
| `max_html_bytes` | `524288` | 4096–4194304 | HTML bytes parsed per page. |
| `max_inline_bytes` | `262144` | 4096–1048576 | Inline script bytes parsed across all pages. |
| `include_inline` | `true` | boolean | Parse inline `<script>` blocks as well as external scripts. |
| `concurrency` | `5` | 1–25 | Concurrent page and script requests. |
| `max_redirects` | `1` | 0–3 | Redirect hops followed while collecting scripts. |

### Metrics and findings

The module records `pages`, `page_requests`, `page_failures`, `scripts`,
`script_requests`, `script_failures`, `inline_scripts`, `references`,
`endpoints`, `out_of_scope`, `errors`, and `truncated`. Each reference emits one
`url` asset. When at least one reference is found, it emits one `fuzz.js` finding
with `info` severity and medium confidence, listing a bounded sample of endpoints
and their source scripts.

### Example

```yaml
version: 1
name: lab-js
description: Extract endpoint references from lab pages and scripts.
modules: [fuzz.js]
options:
  fuzz.js:
    max_pages: 3
    max_scripts: 10
    include_inline: true
    concurrency: 3
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-js.yml --authorized
```

---

## `fuzz.recursive`

Extends wordlist probing one directory level at a time. It seeds from the
directory of each in-scope `url` asset (or the target root), then probes the
bundled or operator path list under every current seed with the same random
baseline calibration used by the other fuzz modules.

After each level, a confirmed response becomes a new seed for the next level only
when it looks like a directory:

1. the status is interesting and it survived soft-404 filtering;
2. a `200` response has an HTML or text content type;
3. the last path segment has no dot, so files such as `app.js` or `data.json` are
   never treated as directories.

A redirect response is accepted as a directory hint without following it. Each
level records baselines for its own seeds, and every child seed is re-checked
against the scope matcher before it is queued.

Recursion is capped three ways: `max_depth` levels below the seeds (`0` probes
only the seeds), `max_directories` total directory seeds, and `max_candidates`
total seed/path probes across every level. The per-level word budget is the
remaining candidate budget divided across the current seeds, so a single seed
cannot consume the whole run. Reaching any cap sets `truncated`.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator path list; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled path list. |
| `max_depth` | `1` | 0–3 | Directory levels probed below the seeds. |
| `max_directories` | `10` | 1–50 | Distinct directory seeds visited per run. |
| `max_candidates` | `500` | 1–5000 | Seed/path probes across every level. |
| `concurrency` | `5` | 1–25 | Concurrent candidate requests per level. |
| `baseline_samples` | `2` | 2–5 | Random baseline requests per seed and level. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that marks a soft-404. |
| `max_redirects` | `0` | 0–3 | Redirect hops followed for candidate requests. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |

At least one of `include_bundled` or `wordlist` must be enabled. The bundled list
is `src/reconforge/wordlists/paths.txt`, shared with `fuzz.discovery`. Entries are
normalised to safe relative paths; absolute paths, traversal segments, query
strings, and unusual characters are discarded.

### Metrics and findings

The module records `seeds`, `directories`, `levels`, `candidates`, `requests`,
`baseline_requests`, `baseline_failures`, `discovered`, `soft_404`, `not_found`,
`failed`, `skipped_seeds`, `out_of_scope`, `errors`, and `truncated`. Each
discovery emits one `url` asset with `source: fuzz.recursive`, its seed and
candidate, and response metadata. When at least one path is found, it emits one
`fuzz.recursive` finding with `info` severity and medium confidence. Detection is
an observation, not proof of a vulnerability.

### Example

```yaml
version: 1
name: lab-recursive
description: Recurse two levels under known lab directories.
modules: [fuzz.recursive]
options:
  fuzz.recursive:
    include_bundled: true
    max_depth: 2
    max_directories: 6
    max_candidates: 150
    concurrency: 3
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-recursive.yml --authorized
```

---

## `fuzz.vhosts`

A bounded virtual-host pass. It does not resolve or contact each candidate name;
it connects only to an address the scan target actually resolves to and varies
the `Host` header. The logical target URL remains authoritative for scope checks,
rate limiting, and TLS SNI, while the connection is pinned to the validated
address. A candidate can therefore only be observed through Host-header routing;
TLS SNI stays the target hostname, so SNI-only virtual hosts are not detected.

Candidates come from:

1. earlier in-scope host assets (`domain`, `subdomain`, `host`, and `ip` values
   are filtered; IP literals cannot be used as a Host name);
2. the bundled or operator wordlist. Fully qualified entries are used as written;
   bare labels are expanded as `label.<target>` for a domain target. For an IP
   target, bare labels are skipped.

For each allowed scheme (`https` then `http` by default, intersected with the
scope file), the module resolves the target through `ScopeGuard.require_url`,
pins the first validated address, and establishes:

1. a stable baseline with the real target `Host` (`baseline_samples` requests);
2. one random control `Host` such as `reconforge-<random>.<target>`, which is a
   calibration name and is not treated as an asset or a scan target;
3. one `GET` per candidate `Host` against the target root.

Only responses with an interesting status that differ from both the baseline and
the control are reported. Redirects are never followed for pinned requests: the
shared client rejects `max_redirects > 0` in that mode and returns a redirect
response as-is, so a 3xx route can still be reported. Every candidate is checked
against the scope matcher before the request, and the pinned address is
re-validated by `ScopeGuard.require_pinned` for every request.

### Configuration

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator host-label list; merged after the bundled list. |
| `include_bundled` | `true` | boolean | Include the bundled virtual-host label list. |
| `schemes` | `https`, `http` | 1+ of `http`/`https` | Schemes probed, intersected with the scope file. |
| `max_candidates` | `100` | 1–20000 | Distinct Host names probed per scheme. |
| `concurrency` | `5` | 1–25 | Concurrent candidate requests. |
| `baseline_samples` | `2` | 2–5 | Baseline requests with the real target Host per scheme. |
| `similarity_threshold` | `0.95` | 0.5–1.0 | Token-set Jaccard score that treats a response as unchanged. |
| `max_body_bytes` | `65536` | 4096–1048576 | Body bytes profiled per response. |

At least one of `include_bundled` or `wordlist` must be enabled. The bundled list
lives at `src/reconforge/wordlists/vhosts.txt` and covers common application,
admin, environment, mail, and infrastructure labels. Lines starting with `#` are
ignored. Entries with path separators, userinfo, ports, or IP literals are
discarded.

### Metrics and findings

The module records `schemes`, `candidates`, `allowed_candidates`, `requests`,
`baseline_requests`, `baseline_failures`, `control_requests`, `control_failures`,
`discovered`, `hosts`, `unchanged`, `failed`, `unstable`, `skipped_bases`,
`skipped_candidates`, `denied_schemes`, `errors`, and `truncated`. Each
discovered Host name emits one `host` asset with `source: fuzz.vhosts`,
`virtual_host: true`, the responding schemes, the pinned address, the target base
URL, response metadata, and one record per scheme. When at least one host is
found, the module emits one `fuzz.vhosts` finding. Its severity is `medium` when a
label suggests administration, an internal environment, or infrastructure (for
example `admin`, `internal`, `staging`, `jenkins`, or `vpn`), and `info`
otherwise; confidence is high. A finding is a routing observation, not proof of
vulnerability.

### Example

```yaml
version: 1
name: lab-vhosts
description: Look for Host-header vhosts on an authorized lab address.
modules: [fuzz.vhosts]
options:
  fuzz.vhosts:
    include_bundled: true
    schemes: [https, http]
    max_candidates: 50
    concurrency: 4
    baseline_samples: 2
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-vhosts.yml --authorized
```

For an IP target, supply fully qualified names in a wordlist or run subdomain
discovery first so known host assets are available:

```bash
reconforge scan 192.0.2.10 -m fuzz.vhosts --authorized
```

The built-in `deep` profile includes all eight fuzz modules because it selects
the `fuzz` category. `safe` and `standard` do not, so fuzzing is always an
explicit choice.
