# ReconForge Roadmap

This roadmap is sequential. Each phase ends with a working, tested, documented
increment. No phase starts before the previous phase's exit criteria are met.
Timelines are intentionally omitted; quality gates matter more than dates.

Legend: `[x]` complete, `[ ]` planned.

---

## Phase 0 — Foundation and design (complete)

**Goal:** establish the repository, licence, packaging, and the design contract.

Deliverables:

- [x] `AGENTS.md` — contributor and AI-agent rules
- [x] `README.md` — scope, status, target interface, legal notice
- [x] `LICENSE` — Apache-2.0
- [x] `pyproject.toml` — packaging, dependencies, Ruff, mypy, pytest, coverage
- [x] `.gitignore` — Python, runtime data, secrets, editor noise
- [x] `docs/ARCHITECTURE.md` — components, contracts, schema, scope model, ADRs
- [x] `docs/ROADMAP.md` — this plan
- [x] `docs/SECURITY.md` — threat model and security policy
- [x] `docs/THIRD_PARTY.md` — dependency licences
- [x] Proposed folder structure (documented, not created empty)

**Exit criteria:** documents reviewed and approved; no application code claimed.

**Status:** complete. Approved to begin Phase 1.

---

## Phase 1 — Core foundations and CLI shell (complete)

**Goal:** a runnable, useful skeleton with real safety primitives.

Deliverables:

- [x] Package skeleton with `__version__`, `py.typed`, and the console entry point.
- [x] Error taxonomy (`core/errors.py`) and structured logging configuration.
- [x] Configuration system: typed dataclasses, YAML loading, env overrides, path
  resolution (XDG), secret redaction, validation with actionable messages.
- [x] Scope engine: domain/IP/CIDR/port/method matching, exclusions, private-range
  policy, compiled digest, authorization requirement model.
- [x] DNS resolver wrapper with timeouts, caching, and address validation.
- [x] HTTP layer: shared client factory, response size caps, retry policy, global
  and per-host token buckets.
- [x] Domain models: assets, findings, result envelope, enums, normalization.
- [x] CLI shell: `version`, `doctor`, `config show|validate|paths`, global options
  (`--config`, `--json`, `--verbose`, `--debug`, `--offline`).
- [x] `reconforge doctor` reports Python version, config validity, data directory
  permissions, DNS reachability (opt-in), and optional tool availability.

Tests:

- [x] Unit tests for config precedence, path resolution, secret redaction.
- [x] Table-driven scope tests: suffix boundaries, IDNA, CIDR edges, deny-wins,
  reserved ranges, method/port intersection.
- [x] Rate-limiter timing tests with a fake clock.
- [x] DNS validation tests with a fake resolver.
- [x] CLI tests with `CliRunner`: exit codes, `--json` stdout cleanliness,
  authorization gate.

**Exit criteria:** `pip install -e .` works; `reconforge version` and
`reconforge doctor` run on Linux; `ruff`, `mypy`, and `pytest` pass; ≥ 85%
coverage on core/config/scope/net-adjacent logic; no network in unit tests.

**Status:** complete. Verified on WSL Ubuntu with Python 3.12.16; 258 tests pass,
coverage is 96% overall, and source passes Ruff, `ruff format --check`, and
strict mypy. `--workspace` moves to Phase 2 because workspaces are a storage
feature.

Note: local development started on Windows/Python 3.11 in Phase 0; Phase 1
verification ran on Linux with Python 3.12.

---

## Phase 2 — Storage, workspaces, and scan lifecycle (complete for the core layer)

**Goal:** durable, resumable scans with an audit trail.

Deliverables:

- [x] SQLite database bootstrap: WAL, foreign keys, busy timeout, `0600` mode.
- [x] Versioned migrations (`0001_init.sql`) and a small repository layer for
  workspaces, scans, module runs, assets, findings, observations, cache, and
  audit.
- [x] Upsert and deduplication semantics with stable normalized keys.
- [x] Workspace commands: `create`, `list`, `show`, `current`, `use`, `update`,
  `remove`; `workspace.yml` and `scope.yml` files under the data directory.
- [x] Scan lifecycle in the engine: plan → execute → checkpoint → resume →
  finalize, including partial/failed/cancelled outcomes.
- [x] Scheduler: bounded concurrency, transient retry policy, per-module timeout,
  cooperative cancellation, scope errors never retried.
- [x] Profiles as data; built-in `passive`/`safe`/`standard`/`deep` profiles and
  custom profiles validated against hard safety caps.
- [x] Audit log table plus append-only JSONL, with redaction; authorization and
  denial records.
- [x] Checkpoint round-trip and resume that skips completed modules.
- [x] Workspace-aware configuration layer and global `--workspace` flag.
- [x] Fake modules used only in tests to prove the lifecycle.

Tests:

- [x] Migration from an empty database and rejection of a newer schema.
- [x] Deduplication/idempotency under repeated inserts.
- [x] Checkpoint resume skips completed modules and preserves partial state.
- [x] Cancellation persists a cancelled scan and leaves a consistent database.
- [x] Scope denial is never retried.
- [x] Integration: workspace create → fake scan → assets persisted → resume.
- [x] CLI workspace tests (JSON/text output, errors, config merge).

**Exit criteria:** a resumed scan produces the same final asset set as an
uninterrupted run; the audit log contains authorization and denial records; all
quality gates pass.

**Status:** complete for storage, workspaces, profiles, scheduler, and engine, and
the CLI `scan` command now ships with the Phase 3 passive modules. Verified on
WSL Ubuntu with Python 3.12.16. POSIX signal handling and `workspace export`
remain deferred; cancellation is exercised through `CancellationToken`.

---

## Phase 3 — Passive reconnaissance (complete)

**Goal:** useful results with zero active contact with the target.

Modules, one commit-sized increment each:

- [x] DNS enumeration (A, AAAA, MX, NS, TXT, SOA, CNAME, CAA) — `passive.dns`.
- [x] Certificate Transparency via crt.sh — `passive.ct`.
- [x] Wayback Machine CDX and historical URL discovery — `passive.wayback`.
- [x] DNSSEC posture — `passive.dnssec`.
- [x] SPF, DKIM, DMARC record analysis — `passive.mail`.
- [x] RDAP registration data through IANA's free bootstrap — `passive.rdap`.
- [x] Reverse DNS and PTR correlation — `passive.ptr`.
- [x] ASN and netblock lookup from public sources — `passive.asn`.
- [x] IP intelligence (geolocation/ASN from free endpoints, clearly attributed) —
  `passive.ipintel`.
- [x] Public email discovery beyond published mail records — `passive.emails`.
- [x] Public technology intelligence (public DNS data only) — `passive.tech`.
  Header/HTML fingerprinting remains part of Phase 5.

Requirements:

- [x] Per-provider adapters with quotas, TTL caching, timeouts, and
  schema-validated responses for crt.sh, Wayback, RDAP, and ipwho.is; Team Cymru
  ASN data is consumed over DNS.
- [x] Every module reports partial results when a provider rate-limits.
- [x] Out-of-scope assets are stored but never queued.
- [x] Frozen fixtures for every parser; no live calls in unit tests.
- [x] `scan` command with run/resume, `--module` narrowing, JSON/text output,
  and status exit codes.

**Exit criteria:** the implemented passive suite works with no API keys; each
module has unit tests and fixture coverage; documentation lists data sources,
quotas, and privacy implications.

**Status:** complete and verified on WSL Ubuntu with Python 3.12.16. Eleven
passive modules ship, none requires a key, and every parser has a frozen fixture
or a deterministic fake. See [PASSIVE.md](PASSIVE.md).

---

## Phase 4 — Subdomain enumeration

**Goal:** reliable, bounded subdomain discovery and validation.

Deliverables:

- [x] Passive aggregation from crt.sh and the Wayback Machine
  (`subdomain.passive`).
- [x] DNS brute force with a bundled small wordlist and optional user wordlist,
  sharded and bounded (`subdomain.bruteforce`).
- [x] Permutation generation with configurable depth and alteration rules
  (inside brute force).
- [x] Recursive enumeration with strict depth and result caps
  (`recursive_depth`, `max_recursive_candidates`).
- [x] Wildcard DNS detection and filtering (multiple probe labels, including
  per-parent zones for deeper names).
- [x] DNS validation: A/AAAA/CNAME resolution, deduplication, scope tagging.
- [x] Optional HTTP alive check via the shared client (scope-validated,
  `subdomain.alive`).
- [x] Deterministic cross-module merge and confidence scoring
  (`subdomain.merge`).
- [x] Engine-level asset injection so later modules consume earlier results
  (category phase barriers and `ExecutionContext.known_assets`).

**Exit criteria:** wildcard domains do not poison results; brute force respects
rate limits and cancels cleanly; integration test covers discovery → validation
→ storage.

**Status:** complete for the discovery, merge, and validation workflow, and
verified on WSL Ubuntu with Python 3.12.16. `subdomain.passive`,
`subdomain.bruteforce`, `subdomain.merge`, and `subdomain.alive` ship with unit
tests, target and per-parent wildcard filter tests, recursion cap tests,
rate-limit and cancellation tests, engine phase injection and provenance merge
tests, and CLI integration tests that cover discovery → validation → storage and
discovery → alive checks. The built-in `safe` profile includes passive
aggregation and merge but not DNS brute force; `standard` and `deep` include
discovery, alive checks, and merge. Standalone validation/permutation modules
remain future work. See [SUBDOMAINS.md](SUBDOMAINS.md).

---

## Phase 5 — Active reconnaissance

**Goal:** safe, native active checks with explicit authorization.

Deliverables:

- [x] TCP connect port scanner (asyncio, bounded, configurable port sets, no raw
  sockets, no SYN scanning) — `active.ports`.
- [x] Service identification via port map, TLS handshake, and a single HTTP
  `HEAD` (no banner prompting, no intrusive probes) — `active.services`.
- [x] HTTP probing: status, title, redirect chain (scope-checked), response hashes
  — `active.http`.
- [x] TLS analysis: certificate chain, SANs, expiry, protocol/cipher summary
  — `active.tls`.
- [x] Web crawler: bounded depth/pages, robots/sitemap awareness, same-scope only
  — `active.crawl`.
- [x] HTTP method checks limited to scope-allowed methods; `OPTIONS` where safe —
  `active.methods`.
- [x] Security header analysis — `active.headers`.
- [x] Technology fingerprinting from response headers, HTML markers, generator
  tags, and URL extensions — `active.tech`.
- [ ] Well-known-path technology probes (for example `/wp-login.php`) — deferred
  beyond Phase 5; no such probe ships yet.
- [x] Screenshot collection via optional Playwright, scope-guarded, hard timeouts
  — `active.screenshots`.
- [x] Authorization confirmation mandatory for every command in this phase.

**Exit criteria:** scope guard proves that out-of-scope redirects and
hostnames cannot be contacted; scanner is rate-limited and cancellable;
integration test uses a local fixture server; no exploitation logic exists.

**Status:** complete, verified on WSL Ubuntu with Python 3.12.16. `active.ports`
ships with unit and CLI integration tests, port-scope checks in the matcher and
guard, a fake-connector test double that keeps the suite offline, rate-limit and
cancellation coverage, and its own documentation. `active.services` declares
`active.ports` as a dependency, which the engine honours by splitting
same-category modules into consecutive sub-phases; it consumes port-scan assets,
falls back to its own bounded scan, and records port-map, HTTP `HEAD`, and TLS
handshake metadata. `active.http` declares `active.services` as a dependency,
consumes the web services it identified, sends one scope-checked `GET` per web
target, and records status, title, redirect chain, and response hashes.
`active.tls` re-inspects identified TLS endpoints and records protocol, cipher,
certificate, chain fingerprints, expiry state, and issue findings.
`active.headers` analyses the curated headers that `active.http` stored without
contacting the target, reporting missing baseline headers, weak values, and
version disclosure. `active.tech` depends on `active.http`, re-fetches each
collected URL once through the scope-checked client, and fingerprints servers,
frameworks, CMS platforms, and libraries from headers, HTML markers, generator
tags, and path extensions. `active.methods` probes only methods the scope file
allows, parses `Allow` headers, and reports advertised state-changing methods
without sending them. `active.crawl` walks same-scope links breadth-first within
depth, page, robots, and sitemap limits. `active.screenshots` depends on
`active.http`, captures in-scope URLs through an optional Playwright browser with
hard timeouts, and emits PNG `document` assets; it skips cleanly when the extra
or browser binaries are absent. Well-known-path technology probes remain
deferred. See [ACTIVE.md](ACTIVE.md).

---

## Phase 6 — Fuzzing and content discovery (complete)

**Goal:** repeatable discovery with low false positives.

Deliverables:

- [x] Directory and file discovery with configurable wordlists and extensions —
  `fuzz.discovery`.
- [x] Backup-file discovery with bounded candidate generation — `fuzz.backups`.
- [x] Parameter discovery on existing endpoints (GET-only by default) —
  `fuzz.params`.
- [x] Virtual host discovery via Host header against authorized IPs —
  `fuzz.vhosts`.
- [x] API discovery and Swagger/OpenAPI document detection and parsing —
  `fuzz.api`.
- [x] GraphQL endpoint detection and safe introspection (opt-in) —
  `fuzz.graphql`.
- [x] JavaScript endpoint extraction (static analysis only) — `fuzz.js`.
- [x] Recursive discovery with depth/page caps — `fuzz.recursive`.
- [x] Response comparison: per-seed baseline calibration, status/size/body
  fingerprint and token-similarity filtering, and soft-404 detection —
  `fuzz.discovery`. Simhash-style comparison and per-host caching remain open.

**Exit criteria:** soft-404 handling produces low false positives on a fixture
server; hard caps prevent runaway recursion; scope checks cover vhost hostnames
and discovered URLs.

**Status:** complete, verified on WSL Ubuntu with Python 3.12.16. Unit and CLI
integration tests use offline fake HTTP clients and deterministic resolvers; no
live target was contacted.
`fuzz.discovery` implements bounded path discovery with a bundled wordlist,
operator wordlists, extension expansion, random baseline calibration, and
soft-404 filtering. It emits `url` assets for confirmed hits, requires
authorization, refuses to run without `GET` in scope, and has unit and CLI
integration tests. `fuzz.backups` derives bounded sibling and common backup
names from in-scope URLs, adds a bundled backup list, applies the same baseline
calibration, classifies hit content from a bounded prefix, and emits `url` assets
and a medium-severity finding. `fuzz.params` probes bounded parameter names on
in-scope endpoints with a fixed sentinel, compares each response against stable
baselines and a random control, skips parameters already present on the
endpoint, and emits `GET <url>` endpoint assets plus an info finding. `fuzz.api`
probes bounded Swagger/OpenAPI document paths with the same calibration, parses
only documents that declare a schema version and `paths` mapping, and emits a
`url` asset per document plus one `endpoint` asset per declared method/path pair
without requesting any declared endpoint. `fuzz.vhosts` varies the `Host` header
against an address the target actually resolves to, pins every connection to a
validated literal while keeping the logical URL authoritative for scope and TLS
SNI, calibrates against a stable target baseline and one random control Host, and
emits `host` assets for Host-header routes that differ from both. `fuzz.graphql`
probes bounded GraphQL endpoint paths with one read-only `__typename` query,
requires `POST` in the scope file, calibrates a random-path baseline per seed,
accepts only GraphQL-shaped JSON, and optionally sends one bounded introspection
query per endpoint to record the schema shape without invoking a query field or
mutation. `fuzz.js` statically parses bounded pages and script bodies collected
through the scope-checked client, never executes JavaScript, and emits in-scope
`url` assets for endpoint references while discarding static assets and template
routes. `fuzz.recursive` extends path discovery one directory level at a time,
using the same baseline calibration, accepting only directory-like responses as
new seeds, and enforcing depth, directory, and total-candidate caps. See
[FUZZ.md](FUZZ.md).

---

## Phase 7 — OSINT and vulnerability intelligence

**Goal:** contextual intelligence without exploitation.

**Status: complete.** Phase 7 ships the OSINT and vulnerability-intelligence
modules documented in [OSINT.md](OSINT.md) and [VULN.md](VULN.md):
`osint.github`, `osint.cloud`, `osint.company`, `osint.documents`,
`osint.historical`, `osint.buckets`, `vuln.cve`, `vuln.nuclei`, and
`vuln.config`. They add contextual intelligence without exploitation: external
calls are bounded, rate-limited, and cached; CVE results cite NVD sources and
are confidence-scored; Nuclei runs only operator-supplied templates against
authorized, scope-validated targets; and configuration analysis is derived from
data collected earlier in the scan.

Deliverables:

- [x] GitHub public intelligence via free API (rate-limited, optional token).
- [x] Public document metadata extraction (PDF/Office where feasible; no downloads beyond size caps).
- [x] Domain, email, and company intelligence from public sources.
- [x] Historical asset discovery (CT + Wayback + passive DNS cache).
- [x] Public cloud exposure indicators (bucket/domain naming patterns, opt-in,
  read-only metadata only).
- [x] Nuclei integration: run user-supplied templates against authorized targets,
  parse JSONL, never auto-exploit; template source and digest logged.
- [x] CVE lookup via a free source (NVD API or equivalent) with caching.
- [x] Correlation of technologies/versions with known exposures, clearly marked as
  potential and confidence-scored.
- [x] Configuration analysis findings (missing headers, weak TLS, exposed files).

**Exit criteria:** no exploit execution; CVE results cite sources and are
confidence-scored; all external calls are rate-limited and cached.

---

## Phase 8 — Reporting and comparison (complete)

**Goal:** professional deliverables from stored data.

Deliverables:

- [x] Report document builder with a versioned JSON schema
  (`ReportDocument`, `kind: "reconforge.report"`, `schema_version: 1`).
- [x] JSON, Markdown, HTML (Jinja2, self-contained, autoescaped), CSV renderers,
  including golden-file tests for all four.
- [x] Report sections: scope/authorization, methodology, assets, findings by
  severity, limitations, tool versions, appendix.
- [x] Scan comparison: new/resolved/persistent assets and findings between scans,
  with deterministic JSON and Markdown output and no `generated_at` field.
- [x] Redaction pass for secrets, sensitive mapping keys, control characters,
  and sensitive query parameters, with bounded string lengths.
- [x] CSV formula-injection guard.
- [x] Retention and cleanup command with explicit confirmation, optional
  `storage.retention_days`, report-file path confinement, and opt-in `VACUUM`.
- [x] Performance work: migration `0002_reporting.sql` indexes, paginated storage
  queries, capped/paginated report assembly, and bounded findings ordering.

**Exit criteria:** golden-file tests for every renderer; HTML passes a basic
XSS/fixture test; comparison output is deterministic.

**Status:** complete. Verified on WSL Ubuntu with Python 3.12.16. Report files
are written atomically with mode `0600`; audit events cover report generation,
comparison, and cleanup previews/applies. Deferred follow-ups remain
`workspace export`, POSIX signal wiring, PDF reporting, and broader cross-source
exposure correlation.

---

## Phase 9 — Integrations, plugins, and hardening

**Goal:** interoperability without compromising safety.

Deliverables:

- [x] `integrations.tools` runner: detection, version probes, timeouts, process
  groups, bounded output, structured parsers.
- [x] Adapters for Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF, Nuclei.
- [x] `reconforge doctor --tools` capability matrix.
- [x] Plugin manifest, entry-point discovery, digest allowlisting, API-version
  checks, clear refusal messages.
- [x] Contract tests for every module and plugin.
- [x] Fuzz/robustness tests for parsers and scope matching.
- [x] Packaging polish: man page, shell completions, distro install notes.

**Exit criteria:** missing tools degrade gracefully; fake-binary tests prove
timeouts and cancellation; untrusted plugins do not load without explicit trust.

**Status:** complete. Verified on WSL Ubuntu with Python 3.12.16. External tools
remain optional accelerators; plugins are disabled by default and require a
digest allowlist or one-run `--allow-plugin`. Deferred: plugin process
isolation/sandboxing and plugin auto-install/update.

---

## Phase 10 — Release 1.0

**Goal:** stable, documented, installable release.

Deliverables:

- Freeze public CLI and module API; write migration notes for any changes.
- Complete `docs/CLI.md`, `docs/CONFIGURATION.md`, `docs/MODULES.md`,
  `docs/PLUGINS.md`, and a worked lab walkthrough.
- Linux installation verification on Kali, Ubuntu, Debian, and Parrot (clean
  venv and pipx).
- Security review of scope enforcement, subprocess handling, and report output.
- Performance benchmarks on representative workspaces.
- SBOM, checksums, signed tag, changelog, contribution guide.
- Issue templates and a private security-reporting channel.

**Exit criteria:** all tests green on supported distributions; no known
high-severity security defects; documented scope semantics match behaviour;
release checklist signed off.

**Status:** release preparation complete; final release actions pending.
Completed and verified locally on WSL Ubuntu with Python 3.12.16:

- [x] Public 1.x API freeze, migration notes, and complete CLI, configuration,
  module, and plugin documentation ([API.md](API.md), [MIGRATION.md](MIGRATION.md),
  [CLI.md](CLI.md), [CONFIGURATION.md](CONFIGURATION.md), [MODULES.md](MODULES.md),
  [PLUGINS.md](PLUGINS.md)).
- [x] Worked loopback-only lab walkthrough ([LAB_WALKTHROUGH.md](LAB_WALKTHROUGH.md),
  `examples/lab/`).
- [x] Security review of scope enforcement, subprocess handling, and report
  output with fixes and documented residual risks
  ([SECURITY_REVIEW.md](SECURITY_REVIEW.md)).
- [x] Reproducible workspace benchmarks and recorded results
  ([PERFORMANCE.md](PERFORMANCE.md), `scripts/benchmark.py`).
- [x] Version `1.0.0` bump, release tooling for SBOMs, checksums, and clean-install
  verification, changelog, contributor guide, issue templates, and release
  runbook ([RELEASE.md](RELEASE.md)).
- [x] Ubuntu clean-install verification (venv and pipx) on WSL;

Remaining release actions, intentionally not marked complete:

- [ ] Clean-install verification on Kali, Debian, and Parrot (unavailable in the
  development environment).
- [ ] Hosted private security-reporting channel enabled and published.
- [ ] Signed `v1.0.0` tag created by the maintainer.
- [ ] Final maintainer release sign-off.

See [RELEASE.md](RELEASE.md) for the authoritative evidence and sign-off matrix.

---

## Deferred / explicitly out of scope

- Exploitation, credential attacks, password spraying, session hijacking.
- Evasion, stealth, or detection bypass.
- Distributed scanning and cloud orchestration.
- Mandatory paid APIs or proprietary components.
- Windows support for 1.x.
- PDF reporting before 1.0 (optional extra afterwards).
- Deferred follow-ups: `workspace export`, POSIX signal wiring, standalone
  subdomain permutation/validation modules and shard resumption, authenticated
  sessions, full-page/video capture, and broader cross-source exposure
  correlation.

---

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Free providers change or rate-limit APIs | Adapter isolation, caching, partial results, documented quotas, multiple sources per capability |
| Scope bypass through redirects or DNS rebinding | Manual redirect validation, pinned resolved addresses, fail-closed behaviour, dedicated tests |
| False positives in fuzzing | Baseline calibration, soft-404 detection, confidence scoring, response comparison |
| External tool output changes | Version probes, tolerant parsers, count malformed lines, never fatal by default |
| Dependency/licence drift | Pinned ranges, `docs/THIRD_PARTY.md`, permissive-only policy for core |
| Long scans exhaust resources | Bounded queues, caps, checkpoints, cancellation, conservative profiles |
| Plugin supply-chain risk | Disabled by default, digest allowlist, no auto-install, audit logging |
