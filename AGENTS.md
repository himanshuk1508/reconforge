# AGENTS.md

Guidance for AI coding agents and human contributors working on ReconForge.

Read this file completely before changing the repository. When this file conflicts
with a request, stop and ask for clarification.

---

## 1. What ReconForge is

ReconForge is a free, open-source, Linux-first reconnaissance framework for
**authorized** penetration testing, bug bounty programs, cybersecurity research,
and isolated laboratory environments. It is written in Python 3.12+, exposes a
Typer/Rich CLI, performs asynchronous network work with HTTPX and dnspython,
stores results in SQLite, and generates JSON, Markdown, HTML, and CSV reports.

**Non-goals (do not implement):** exploitation, credential attacks, password
spraying, denial of service, persistence, evasion of law-enforcement detection,
or any capability intended to harm systems without permission.

---

## 2. Non-negotiable rules

1. **Authorization first.** Every active operation must pass scope validation
   before a single packet is sent. Passive and active modes stay separated.
2. **No paid requirements.** Core functionality must work with free and
   open-source dependencies and public data sources. Optional API keys are
   allowed only where a free tier exists, and must never be hardcoded.
3. **No secrets in the repo.** Never commit tokens, credentials, API keys,
   private hostnames, or customer data. Tests must use obvious fakes.
4. **No destructive requests by default.** Default HTTP methods are `GET` and
   `HEAD`. Anything state-changing must be opt-in, documented, and scoped.
5. **Never claim untested functionality.** If you did not run it, say so.
6. **Never create empty placeholder modules.** Directories and files exist only
   when they contain real, tested behaviour.
7. **Do not rewrite working code blindly.** Read the file, understand the
   callers, then make the smallest coherent change.
8. **Backwards compatibility matters** once a public interface ships. Add
   deprecations before removals.
9. **All modules return the standardized result envelope.** No ad-hoc dicts
   across module boundaries.
10. **Linux is the target platform.** Code may be developed on another OS, but
    paths, signals, permissions, and subprocess behaviour must be POSIX-correct.

---

## 3. Phase workflow (mandatory)

ReconForge is built incrementally. For every module or feature:

1. Explain its purpose.
2. Explain its architecture and where it fits.
3. List required dependencies (and their licences).
4. Define inputs and outputs (assets, findings, errors, metrics).
5. Implement it.
6. Write unit tests; add integration tests where a workflow is involved.
7. Run the tests and the linters.
8. Fix all failures.
9. Update the relevant documentation (`docs/`, docstrings, README status).
10. Leave the tree commit-ready with a clear summary of what changed.

Do not start the next phase until the current phase's exit criteria in
`docs/ROADMAP.md` are met.

---

## 4. Architecture rules

- **Layout:** `src/` layout, package `reconforge`. No code at the repo root
  except packaging and documentation files.
- **Dependency direction:** `cli -> core -> modules -> (models, net, scope,
  storage, integrations)`. Lower layers never import `cli`.
- **Module contract:** every module subclasses `BaseModule` and declares
  `name`, `slug`, `description`, `category`, `requires_authorization`,
  `dependencies`, and a Dataclass config. `run(context) -> ModuleResult`.
- **Persistence is the engine's job.** Modules return data; they may stream
  assets through the context sink for long scans, but they never open SQLite
  connections directly.
- **Scope is a dependency, not a convention.** Network access goes through the
  shared client/guard, which re-checks every request and every redirect hop.
- **External tools are optional.** Detect them, degrade gracefully, invoke them
  with argument arrays (never `shell=True`), enforce timeouts, and parse JSON
  output where the tool provides it.
- **Configuration precedence:** CLI flags > environment > workspace config >
  user config > built-in defaults. Validate with explicit typed models and
  actionable error messages.
- **Async everywhere on the hot path.** Blocking work (SQLite, file IO) goes
  through `asyncio.to_thread`. Never call `time.sleep` in async code.

---

## 5. Code style

- Python 3.12+, PEP 8, 100-column lines, full type hints on public functions.
- Async I/O; no thread pools unless wrapping blocking libraries.
- Dataclasses with `slots=True` for models; `Enum` for closed sets.
- Exceptions derive from `ReconForgeError`; raise specific subclasses and
  include context in the message. Never swallow exceptions silently.
- Logging via the project logger (`reconforge.*`), structured key/value extras.
  Never log secrets, full response bodies, or authorization headers.
- CLI output goes through Rich; machine-readable output goes to stdout only
  when `--json` is requested, so pipes stay clean.
- Docstrings: what and why, not restating the signature.
- Imports sorted by Ruff (`I` rule); no wildcard imports.
- No commented-out code, no debug prints, no dead code.

---

## 6. Testing rules

- Framework: `pytest` (+ `pytest-asyncio`, `respx` for HTTP mocking).
- Unit tests cover every core module and every module's normalization and
  error handling. Target ≥ 85% line coverage for `core/`, `scope/`, `storage/`,
  `config/`, and `reporting/`.
- Unit tests must not touch the network. Freeze/mock all HTTP and DNS.
- Integration tests use temporary SQLite databases and local fixtures only.
- Network tests are marked `@pytest.mark.network` and are skipped by default.
- Tests requiring a third-party binary are marked `@pytest.mark.external_tool`
  and skip cleanly when the binary is absent.
- Never weaken assertion quality just to raise coverage.
- Reproduce every bug in a failing test before fixing it.

Commands:

```bash
ruff check .
ruff format --check .
mypy src
pytest -q
pytest -m "not network and not external_tool" -q
```

---

## 7. Security rules for contributors

- Treat every response, certificate, HTML page, tool output, and config value as
  untrusted input. Bound sizes, validate types, never `eval`.
- Never interpolate untrusted data into shell strings. Use `create_subprocess_exec`.
- Enforce timeouts on all network calls and subprocesses; support cancellation.
- Default-deny active operations outside scope, including redirect targets and
  DNS answers that resolve into private or link-local ranges.
- Do not add telemetry, analytics, or phone-home behaviour.
- Report security issues privately as described in `docs/SECURITY.md`.

---

## 8. Repository conventions

- Branch names: `feat/<scope>`, `fix/<scope>`, `docs/<scope>`, `chore/<scope>`.
- Commit messages: Conventional Commits (`feat(scope): ...`, `fix(cli): ...`).
- One logical change per commit; tests and docs travel with the code.
- Keep `README.md` status accurate. If a feature is not implemented, it is
  listed as planned, not as available.
- Update `docs/THIRD_PARTY.md` whenever a dependency is added or removed.
- Update `docs/ROADMAP.md` when a phase completes or scope changes.

---

## 9. Definition of done

A change is done only when all of the following are true:

- [ ] Behaviour is implemented and documented.
- [ ] Type hints are complete; `mypy` is clean.
- [ ] `ruff check` and `ruff format --check` pass.
- [ ] New code has unit tests; workflows have integration tests.
- [ ] Tests pass locally (state the Python version and OS used).
- [ ] Scope, authorization, and audit implications were considered.
- [ ] No secrets, placeholder modules, or untested claims were added.
- [ ] `README.md` and `docs/` reflect reality.

---

## 10. Current state

- **Phase 0 (complete):** documentation, licence, packaging metadata, repository
  configuration, architecture and roadmap.
- **Phase 1 (complete):** core package skeleton, error taxonomy, logging,
  configuration loader, scope matcher/resolver/guard, HTTP/DNS layer, domain
  models, module registry, CLI shell (`doctor`, `version`, `config`), and their
  tests. Verified on WSL Ubuntu with Python 3.12.16.
- **Phase 2 (complete):** SQLite storage with forward-only migrations,
  records/repositories, workspace service and CLI, profile planning with hard
  caps, bounded scheduler, resumable scan engine, audit trail, and tests.
  Verified on WSL Ubuntu with Python 3.12.16.
- **Phase 3 (complete):** eleven passive modules (`passive.dns`,
  `passive.dnssec`, `passive.mail`, `passive.ct`, `passive.wayback`,
  `passive.rdap`, `passive.ptr`, `passive.asn`, `passive.ipintel`,
  `passive.emails`, `passive.tech`), provider adapters with TTL caching and
  allowlisted transport, the `scan` command with run/resume and JSON/text output,
  and their tests. Verified on WSL Ubuntu with Python 3.12.16. `workspace export`
  and POSIX signal wiring are still deferred. Header/HTML technology
  fingerprinting shipped in Phase 5 as `active.tech`.
- **Phase 4 (complete for discovery and validation):** `subdomain.passive`
  aggregates names from crt.sh and the Wayback Machine and validates them through
  DNS; `subdomain.bruteforce` resolves bundled or operator wordlists in
  cancellation-aware shards, detects target and per-parent wildcard zones, and
  validates bounded permutations and opt-in recursive enumeration;
  `subdomain.merge` deterministically deduplicates earlier-phase assets and
  scores confidence from module overlap and DNS evidence; `subdomain.alive`
  performs scope-checked HEAD/GET checks over in-scope assets discovered earlier
  in the scan. The engine groups modules by category into sequential phases and
  injects earlier-phase assets through `ExecutionContext.known_assets`. All four
  use the shared rate limiter where applicable and have unit, engine, and CLI
  integration coverage. Verified on WSL Ubuntu with Python 3.12.16. Standalone
  validation/permutation modules and shard-level resumption are **not
  implemented**.
- **Phase 5 (complete):** `active.ports` performs bounded TCP connect
  scanning over the target and in-scope host assets discovered earlier. It
  resolves through the scope guard, pins validated address literals, filters
  configured ports through `allow.ports`, shares the rate limiter, and reports
  open/closed/timeout/error probe outcomes without sending application data.
  `active.services` declares `active.ports` as a dependency, consumes its
  `service` assets after a same-category sub-phase split, maps ports to service
  names, sends one scope-checked `HEAD` to web ports, and records TLS handshake
  and verified certificate metadata. It falls back to its own bounded connect
  scan when no port-scan assets are available and never prompts for banners.
  `active.http` declares `active.services` as a dependency, consumes the web
  services it identified, sends one scope-checked `GET` per web target, and
  records status, title, redirect chain, response hash, and basic response
  metadata. It falls back to direct host probing only when no service assets
  exist. `active.tls` also declares `active.services` as a dependency, re-inspects
  TLS endpoints with a handshake-only probe, and records protocol, cipher,
  certificate, chain fingerprints, expiry state, and issue findings.
  `active.headers` declares `active.http` as a dependency and performs
  network-free analysis of the curated response headers that `active.http`
  stored, reporting missing baseline headers, weak values, and version
  disclosure. `active.tech` also depends on `active.http`, re-fetches the
  collected URLs once through the scope-checked client, and fingerprints
  servers, frameworks, CMS platforms, and libraries from headers, HTML markers,
  generator tags, and path extensions; `fetch_html: false` restricts it to stored
  headers. `active.methods` also depends on `active.http`, probes only methods the
  scope file allows (`OPTIONS` by default; `GET`/`HEAD` configurable), parses
  `Allow` headers, and reports advertised state-changing methods without sending
  them. `active.crawl` depends on `active.http`, walks same-scope links
  breadth-first within depth and page limits, honours `robots.txt` by default,
  seeds from sitemaps, and never submits forms. `active.screenshots` depends on
  `active.http`, captures in-scope URLs with an optional Playwright browser, and
  emits PNG `document` assets with base64 data and dimensions; it skips cleanly
  when the browser extra or binaries are absent. Port scope checks live in
  `ScopeMatcher.check_port()` and `ScopeGuard.require_port()`; TCP probing lives
  in `net.ports.TcpConnector`, TLS handshake inspection in
  `net.tls.TlsInspector`, and the optional browser contract in
  `net.browser`/`net.browser_impl`. Unit and CLI integration coverage keep the
  suite offline through fake resolvers, connectors, and browsers. Verified on WSL
  Ubuntu with Python 3.12.16.
- **Phase 6 (complete):** `fuzz.discovery` performs bounded directory and file
  discovery over in-scope web seeds, with a bundled path wordlist, operator
  wordlists, extension expansion, per-seed random baseline calibration, and
  soft-404 filtering based on status, content type, length tolerance, body
  digest, and token-set similarity. It seeds from `active.http` URL assets and
  falls back to the target root, requires authorization, refuses to run when the
  scope file does not allow `GET`, and emits `url` assets for confirmed hits.
  Unit and CLI integration coverage keeps the suite offline through a fake HTTP
  client. Verified on WSL Ubuntu with Python 3.12.16. `fuzz.backups` derives
  bounded sibling backup names from in-scope URL assets, adds a bundled list of
  common archive, database, and configuration names under the origin and each
  source directory, applies the same baseline calibration, classifies hit
  content from a bounded prefix, and emits `url` assets plus a medium-severity
  finding. `fuzz.params` probes bounded query parameter names on in-scope URL
  assets (or the target root) with a fixed sentinel value, requires a stable
  baseline, sends one random control parameter, and reports only responses that
  differ from both the baseline and the control while skipping parameters already
  present on the endpoint. It emits `GET <url>` `endpoint` assets and an
  info-severity finding. `fuzz.api` probes bounded Swagger/OpenAPI document paths
  with the same calibration, parses only documents that declare a schema version
  and `paths` mapping, and emits a `url` asset per document plus one `endpoint`
  asset per declared method/path pair without requesting any declared endpoint.
  `fuzz.vhosts` varies the `Host` header while connecting only to an address the
  target actually resolves to. The shared client pins the TCP connection to a
  validated literal but keeps the target URL authoritative for scope, rate
  limiting, and TLS SNI; the guard verifies the pinned literal is one of the
  target's resolved addresses. It calibrates against a stable target baseline and
  one random control Host, emits `host` assets with `virtual_host: true`, and
  requires authorization and `GET`. `fuzz.graphql` probes bounded GraphQL endpoint
  paths with one read-only `{ __typename }` query, requires `POST` in the scope
  file, calibrates against random-path baselines, and accepts only GraphQL-shaped
  JSON. Opt-in introspection sends one bounded `__schema` query per endpoint and
  records query, mutation, and subscription type names, type and directive counts,
  and bounded type names without invoking any query field or mutation.
  `fuzz.js` collects scripts from bounded in-scope pages and direct script assets,
  applies static regular expressions to quoted absolute and root-relative
  references, never executes JavaScript, discards static and template-route
  references, and emits in-scope `url` assets. `fuzz.recursive` repeats the
  bounded path wordlist one directory level at a time, accepts only
  directory-like responses as new seeds, and enforces depth, directory, and
  total-candidate caps. Unit and CLI integration coverage keeps the suite offline
  through fake HTTP clients.
- **Phase 7 (complete):** OSINT and vulnerability intelligence are implemented
  and documented in `docs/OSINT.md` and `docs/VULN.md`.
  - `osint.github` sends one bounded, cached repository search to the GitHub REST
    API (`api.github.com`), keeps only explicitly public metadata, and emits
    repository `url` assets, `organization` assets for organization owners, and
    confidence-scored informational findings. It never contacts the target,
    clones or downloads a repository, or executes code. An optional token is
    resolved through `SecretStore` from `providers.github.token_env`;
    authenticated and anonymous requests use separate cache discriminators
    without putting the secret in the cache key. `ProviderRuntime` carries an
    optional secret store, and `JsonProvider` accepts request headers and a
    `_before_request` pacing hook that runs only on cache misses.
  - `osint.cloud` performs a similar repository search under the distinct
    `cloud` provider entry and records confidence-scored findings.
  - `osint.company` queries the public Wikipedia API for bounded company
    background and records low-confidence `osint.company_profile` findings.
  - `osint.documents` parses bounded PDF info-dictionary metadata from document
    assets already collected; it never downloads or renders a document.
  - `osint.historical` correlates host assets recorded by `passive.ct` and
    `passive.wayback` and emits confidence-medium historical findings.
  - `osint.buckets` derives candidate bucket/container names from the target and
    can opt in to one read-only metadata probe per candidate through the
    provider transport. It never writes, lists object names, or downloads
    objects, and marks candidates as potential exposures rather than proof.
  - `vuln.cve` looks up explicit CVE identifiers or correlates versioned
    `technology` assets emitted by `active.tech` against the NVD API 2.0. The
    `nvd` provider caches responses for 24 hours, allowlists
    `services.nvd.nist.gov`, paces real requests at roughly one every six seconds
    anonymously and every 0.6 seconds with an optional `apiKey` resolved from
    `providers.nvd.token_env`, and never delays a cache hit. The module requires a
    `vulnerable: true` CPE match with the requested vendor and product, honours
    concrete versions and NVD version ranges, caps confidence at medium, and emits
    confidence-scored findings with CVSS, CWE, reference, and CISA KEV metadata.
  - `vuln.nuclei` runs operator-supplied templates against authorized, in-scope
    targets using an argument array, a bounded timeout, and a capped JSONL
    output. It never downloads templates, enables interactsh, or executes an
    exploit; template source paths and SHA-256 digests are logged and stored in
    evidence. It skips cleanly when the binary, templates, or authorization are
    absent.
  - `vuln.config` is network-free and consolidates missing/weak security
    headers, weak/expired/untrusted TLS, and confirmed sensitive-looking files
    from assets emitted by earlier active and fuzz modules.
- **Phase 8 (complete):** `reporting.document` defines the immutable, redacted
  `ReportDocument` (`kind: "reconforge.report"`, `schema_version: 1`);
  `reporting.redact` strips control characters, redacts secret-shaped values,
  sensitive keys, and sensitive URL query parameters, and bounds strings to 4096
  characters; `reporting.builder` reads only through async `Storage`, defaults
  to the latest scan, paginates with caps (`max_assets=10000`,
  `max_findings=5000`), and records truncation. JSON, Markdown, self-contained
  CSP-safe Jinja2 HTML (`default-src 'none'`, no scripts or remote assets,
  autoescaped), and formula-guarded CSV renderers share that document.
  `reporting.comparison` produces deterministic, redacted JSON/Markdown
  comparisons (`kind: "reconforge.comparison"`, no `generated_at`): asset deltas
  use exact `asset_sources` observations and finding deltas use a documented
  `first_seen`/`last_seen` interval heuristic. `reporting.output.write_atomic`
  writes report files atomically with mode `0600`. Migration
  `0002_reporting.sql` adds reporting/comparison/cleanup indexes (schema version
  2); storage adds pagination/counts, severity-ordered findings, per-scan asset
  lookup, the report registry, cleanup planning (`storage.retention.py`), and
  `VACUUM`. CLI adds `report generate`, `report compare`, and
  `workspace cleanup` (preview by default; deletion only with `--confirm`;
  report-file removal confined to `<workspace>/reports/`; audit records never
  deleted; `--vacuum` opt-in) with `report.generated`, `report.compared`, and
  `workspace.cleanup` audit events. Optional `storage.retention_days`
  (`RECONFORGE_STORAGE_RETENTION_DAYS`, 1–3650, default unset) supplies the cleanup
  default. Golden fixtures live in `tests/fixtures/reporting/`. Verified on WSL
  Ubuntu with Python 3.12.16.
- **Phase 9 (complete):** `integrations.tools` provides the shared external-tool
  runner (detection cache with bounded version probes, argument-array execution
  with no shell, minimal environment, temporary cwd, timeout and cancellation
  process-group kill, bounded stdout/stderr, JSONL/version parsers) and
  `integrations.adapters` provides Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF,
  and Nuclei adapters that skip missing or unsupported binaries, parse
  untrusted structured output, discard malformed records, and re-check scope
  through a fail-closed callback. `ExecutionContext.tools` exposes the
  configured runner. `reconforge doctor --tools` reports a structured
  capability matrix in text and JSON while preserving the summary check.
  `plugins.manifest` and `plugins.loader` implement disabled-by-default
  `reconforge.modules` entry-point discovery, manifest validation (API version
  1, permissions, `min_reconforge`, module class), distribution digest
  allowlisting, one-run `--allow-plugin`, contract checks, duplicate-slug
  refusal, and `plugin.loaded`/`plugin.refused` audit events recorded by `scan`.
  Contract, parser/scope robustness, CLI plugin, fake-subprocess timeout and
  cancellation, and packaging tests cover the phase. Packaging adds
  `packaging/man/reconforge.1`, Bash/Zsh/Fish completions, `MANIFEST.in`, and
  `docs/PACKAGING.md`. New docs include `docs/PLUGINS.md`. Verified on WSL
  Ubuntu with Python 3.12.16.
- **Phase 10 (release preparation complete; final release actions pending):**
  version `1.0.0` with the frozen 1.x public API and migration notes
  (`docs/API.md`, `docs/MIGRATION.md`); completed CLI, configuration, module,
  and plugin documentation; a worked loopback-only lab walkthrough in
  `examples/lab/` and `docs/LAB_WALKTHROUGH.md`; a 1.0 security review with
  fixes and residual risks in `docs/SECURITY_REVIEW.md`; reproducible workspace
  benchmarks in `scripts/benchmark.py` with recorded results in
  `docs/PERFORMANCE.md`; release tooling in `scripts/verify_install.sh`,
  `scripts/sbom.py`, and `scripts/checksums.py`; clean-install verification
  matrix in `docs/INSTALL_VERIFICATION.md`; release runbook and sign-off matrix
  in `docs/RELEASE.md`; plus `CHANGELOG.md`, `CONTRIBUTING.md`, security policy
  files, and issue/PR templates. Verified on WSL Ubuntu with Python 3.12.16.
  Still pending (not completed, do not claim otherwise): clean-install
  verification on Kali, Debian, and Parrot; the hosted private
  security-reporting channel and advisory URL; the signed `v1.0.0` release tag;
  and final maintainer release sign-off. See `docs/RELEASE.md`.
- Deferred and not implemented: `workspace export`, POSIX signal wiring,
  standalone subcommand groups (`passive`, `active`, `subdomains`, `osint`,
  `fuzz`), standalone subdomain permutation/validation modules and shard-level
  resumption, well-known-path technology probes, authenticated sessions,
  full-page/video capture, PDF reporting, broader cross-source exposure
  correlation, plugin process isolation/sandboxing, and plugin auto-install or
  update. Do not claim otherwise.

See `docs/ROADMAP.md` for the full sequence and `docs/ARCHITECTURE.md` for the
design the implementation must follow.
