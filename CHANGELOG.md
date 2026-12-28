# Changelog

All notable changes to ReconForge are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

No unreleased changes yet.

## [1.0.0] - 2026-12-28

First stable release. The `0.1.x` line was a development snapshot and was never
published as a supported release; see [docs/MIGRATION.md](docs/MIGRATION.md).

### Added

- Scope engine with immutable scope policies, strict YAML parsing, deny-wins
  semantics, public-suffix validation, DNS answer validation, per-hop redirect
  checks, and explicit loopback/private lab mode.
- Shared asynchronous HTTP and DNS layer with rate limiting, bounded responses,
  redirect handling, validated-address pinning, and provider transport
  allowlisting with TTL caching.
- SQLite storage with forward-only migrations (schema version 2), workspaces,
  scans, module runs, asset/finding deduplication, resumable checkpoints, audit
  events, retention cleanup, and `VACUUM` support.
- Profile planning with hard caps, module registry, bounded scheduler, and the
  `scan` workflow including run and resume.
- 41 built-in modules across passive reconnaissance (`passive.*`), subdomain
  discovery and validation (`subdomain.*`), active reconnaissance (`active.*`),
  content/API/parameter discovery (`fuzz.*`), OSINT (`osint.*`), and
  vulnerability intelligence (`vuln.*`). See [docs/MODULES.md](docs/MODULES.md).
- Versioned, redacted reports in JSON, Markdown, self-contained CSP-safe HTML,
  and formula-guarded CSV, plus deterministic scan comparison, atomic report
  output, and confirmed workspace retention cleanup.
- Shared bounded external-tool runner and adapters for Subfinder, Amass, HTTPX,
  Nmap, Naabu, FFUF, and Nuclei, with `reconforge doctor --tools` capability
  reporting.
- Disabled-by-default plugin loading with manifest validation, entry-point
  discovery, distribution digest allowlisting, API-version checks, and
  `--allow-plugin` one-run trust.
- Workspace `local-lab` walkthrough under [examples/lab](examples/lab) with a
  loopback-only fixture, example scope/profile/config, and
  [docs/LAB_WALKTHROUGH.md](docs/LAB_WALKTHROUGH.md).
- Frozen 1.x interface documentation in [docs/API.md](docs/API.md), module
  catalogue in [docs/MODULES.md](docs/MODULES.md), migration notes in
  [docs/MIGRATION.md](docs/MIGRATION.md), complete CLI/configuration/plugin
  documentation, and a [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) record.
- Release tooling: [scripts/verify_install.sh](scripts/verify_install.sh) for
  clean venv and pipx verification, [scripts/benchmark.py](scripts/benchmark.py)
  for reproducible workspace benchmarks with results in
  [docs/PERFORMANCE.md](docs/PERFORMANCE.md),
  [scripts/sbom.py](scripts/sbom.py) for CycloneDX 1.5 JSON SBOMs, and
  [scripts/checksums.py](scripts/checksums.py) for SHA-256 manifests.
- Contributor guide, changelog, release checklist, GitHub issue forms, pull
  request template, and security policy files.

### Changed

- Version bumped to `1.0.0`; the public CLI, configuration, workspace, report,
  comparison, plugin, and module contracts are frozen for the 1.x line.
- `docs/CONFIGURATION.md`, `docs/CLI.md`, `docs/PLUGINS.md`, and
  `docs/PACKAGING.md` now describe implemented behaviour, bounds, and defaults.
- CLI relative `--profile` paths are documented as resolving against the
  configuration directory.
- Packaging metadata now describes a stable release and includes release
  scripts/examples in the source distribution.

### Fixed

- HTTP connections are pinned to a validated address literal while the logical
  URL remains authoritative for `Host`, SNI, scope, and rate limiting, closing a
  DNS-rebinding gap between validation and connection.
- Nmap XML parsing rejects unsafe port identifiers and oversized numeric fields
  and bounds parsed records.
- CSV formula-injection protection also strips leading Unicode whitespace
  before checking formula prefixes.
- Security documentation now matches implemented behaviour for runtime
  scope denials, audit coverage, TLS verification, cache keys, and temporary
  file handling.

### Security

- Completed the 1.0 security review covering scope enforcement, subprocess
  handling, and report output; findings SR-01 through SR-04 are fixed and
  residual risks are documented in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).
- Release artifacts are covered by a SHA-256 checksum manifest and a
  CycloneDX JSON SBOM generated from a clean runtime install.
- Added issue templates that direct vulnerability reports away from public
  issues; private vulnerability reporting requires hosting configuration by the
  repository owner and remains pending until that is enabled.

### Not included

Deferred items are not part of 1.0.0: `workspace export`, POSIX signal wiring,
standalone `passive`/`active`/`subdomains`/`osint`/`fuzz` command groups,
standalone subdomain permutation/validation modules and shard-level resumption,
authenticated sessions, full-page/video capture, PDF reporting, broader
cross-source exposure correlation, and plugin process isolation or auto-install.
See [docs/ROADMAP.md](docs/ROADMAP.md).
