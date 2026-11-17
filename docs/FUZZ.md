# Fuzzing and Content Discovery

Phase 6 discovers hidden paths and files on authorized web targets with low
false-positive rates. Like any active phase, every module requires a confirmed
scope file and the `--authorized` CLI flag, and every request is re-checked by
the scope guard.

Phase 6 is **in progress**. `fuzz.discovery` and `fuzz.backups` are implemented.
Parameter, virtual-host, API, GraphQL, JavaScript-endpoint, and recursive
discovery modules are not implemented yet.

| Slug | Name | Target traffic | Status |
| --- | --- | --- | --- |
| `fuzz.discovery` | Directory and file discovery | Bounded, scope-checked `GET` requests plus random baseline requests | Implemented |
| `fuzz.backups` | Backup-file discovery | Bounded, scope-checked `GET` requests derived from in-scope URLs | Implemented |
| `fuzz.params` | Parameter discovery | — | Planned |
| `fuzz.vhosts` | Virtual-host discovery | — | Planned |
| `fuzz.api` | API and schema discovery | — | Planned |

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

The built-in `deep` profile includes both fuzz modules because it selects the
`fuzz` category. `safe` and `standard` do not, so fuzzing is always an explicit
choice.
