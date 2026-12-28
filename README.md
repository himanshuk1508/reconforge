# ReconForge

**Authorized reconnaissance, forged into a repeatable workflow.**

ReconForge is a modular, asynchronous, command-line reconnaissance framework for
Linux. It is built for authorized penetration tests, bug bounty programs,
security research, and controlled lab environments — bringing passive and active
reconnaissance, subdomain enumeration, OSINT, content discovery, and reporting
into a single extensible tool with explicit scope enforcement.

ReconForge is free and open source. It requires no paid subscriptions, no cloud
account, and no proprietary services. Optional integrations with well-known
reconnaissance tools are supported but never mandatory.

> **Project status: Release 1.0 — Phase 10 release preparation (complete; final
> release actions pending).**
> Phase 1 delivered configuration, logging, scope enforcement, the shared
> HTTP/DNS layer, domain models, and the `version`, `doctor`, and `config`
> commands. Phase 2 added SQLite storage with migrations, workspaces, profile
> planning, the scheduler, the resumable scan engine, and the `workspace`
> command group. Phase 3 adds eleven passive modules (`passive.dns`,
> `passive.dnssec`, `passive.mail`, `passive.ct`, `passive.wayback`,
> `passive.rdap`, `passive.ptr`, `passive.asn`, `passive.ipintel`,
> `passive.emails`, `passive.tech`), third-party provider adapters with TTL
> caching, and the `scan` command. Phase 4 adds `subdomain.passive` (crt.sh and
> Wayback aggregation with DNS validation), `subdomain.bruteforce` (bundled and
> operator wordlists, sharded DNS resolution, target and per-parent wildcard
> filtering, bounded permutations, and opt-in recursion), `subdomain.merge`
> (deterministic cross-module deduplication and confidence scoring), and
> `subdomain.alive` (scope-checked HEAD/GET checks over assets discovered
> earlier in the scan). Phase 5 begins with `active.ports`, a bounded,
> rate-limited, scope-checked TCP connect scanner, and `active.services`, which
> consumes its `service` assets, maps ports to service names, sends a single
> scope-checked `HEAD` to web ports, and records verified TLS handshake metadata.
> `active.http` then probes those web services with one scope-checked `GET` and
> records status, title, redirects, response hashes, and a curated header subset.
> `active.tls` analyses TLS endpoints for protocol, cipher, certificate, chain
> fingerprints, and expiry state, `active.headers` performs network-free
> security-header analysis over the headers `active.http` stored, and
> `active.tech` fingerprints servers, frameworks, and libraries from scoped
> headers and HTML, `active.methods` checks the HTTP methods the scope file
> allows and reports advertised methods, and `active.crawl` follows same-scope
> links within depth, page, robots, and sitemap limits. Phase 6 begins with
> `fuzz.discovery`, a bounded, scope-checked directory and file discovery pass
> with bundled and operator wordlists, extension expansion, and per-seed
> baseline calibration that filters soft-404 responses. `fuzz.backups` derives
> bounded sibling and common backup names from in-scope URLs, uses the same
> calibration, and classifies likely archive, database, source, and
> configuration content. `fuzz.params` probes bounded query parameter names on
> in-scope endpoints and reports only responses that differ from both a stable
> baseline and a random control. `fuzz.api` probes bounded Swagger/OpenAPI
> document paths, parses documents that declare a schema version and `paths`, and
> records declared endpoints without requesting them. `fuzz.vhosts` varies the
> `Host` header against an address the target actually resolves to, pins each
> connection to a validated literal, and reports routes that differ from a stable
> target baseline and a random control Host. `fuzz.graphql` probes bounded
> GraphQL endpoint paths with a read-only `__typename` query and can opt in to one
> safe schema introspection request per endpoint. `fuzz.js` extracts endpoint
> references from bounded pages and script bodies without executing JavaScript,
> and `fuzz.recursive` repeats bounded path discovery across capped directory
> levels. Phase 6 is complete. Phase 7 adds public GitHub and cloud repository
> intelligence, Wikipedia company context, bounded document metadata parsing,
> historical asset correlation, and opt-in read-only cloud bucket indicators. It
> also adds `vuln.cve` NVD lookups with versioned technology correlation,
> `vuln.nuclei` integration for operator-supplied templates against authorized
> targets, and `vuln.config` consolidation of header, TLS, and exposed-file
> findings. No module executes an exploit. Phase 8 adds a versioned,
> immutable report document with redaction, JSON, Markdown, self-contained
> CSP-safe HTML, and formula-guarded CSV renderers, deterministic scan
> comparison, atomic owner-only report files, and confirmed workspace retention
> cleanup with `VACUUM` support. Phase 9 adds a shared bounded external-tool
> runner, adapters for Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF, and Nuclei,
> a `doctor --tools` capability matrix, opt-in plugin loading with manifest,
> entry-point discovery, distribution digest allowlisting, API-version and
> contract checks, audit records, and packaging assets (man page, shell
> completions, and distro notes). Phase 10 completes release preparation:
> frozen 1.x API and migration notes, complete CLI/configuration/module/plugin
> documentation, a worked local-lab walkthrough, a security review with fixes
> and documented residual risks, reproducible workspace benchmarks, release
> tooling for SBOMs/checksums/clean-install verification, version `1.0.0`,
> changelog, contributor guide, and issue/PR templates. Cross-distribution
> install verification on Kali, Debian, and Parrot, the hosted private
> security-reporting channel, the signed `v1.0.0` tag, and maintainer release
> sign-off are still pending; see [docs/RELEASE.md](docs/RELEASE.md).
> `workspace export` and PDF reporting remain deferred; see
> [docs/ROADMAP.md](docs/ROADMAP.md).

## What works today

```bash
reconforge --help
reconforge version
reconforge doctor
reconforge doctor --tools
reconforge doctor --no-tools
reconforge config validate
reconforge config paths
reconforge --json config show
reconforge workspace create "Acme Lab" --scope scope.yml
reconforge workspace list
reconforge workspace show acme-lab
reconforge workspace use acme-lab
reconforge workspace update acme-lab --scope new-scope.yml
reconforge workspace remove acme-lab
reconforge workspace cleanup --older-than-days 30
reconforge workspace cleanup --older-than-days 30 --confirm --vacuum
reconforge report generate --format html --output report.html
reconforge report compare --baseline scan_old --current scan_new --format json
reconforge scan example.com
reconforge scan example.com --module passive.dns
reconforge scan example.com --module osint.github
reconforge --json scan example.com --module passive.ct
reconforge scan example.com --module subdomain.passive
reconforge scan example.com --module subdomain.bruteforce
reconforge scan example.com -m subdomain.bruteforce -m subdomain.alive --authorized
reconforge scan example.com --module active.ports --authorized
reconforge scan example.com -m active.ports -m active.services --authorized
reconforge scan example.com -m active.ports -m active.services -m active.http --authorized
reconforge scan example.com -m active.ports -m active.services -m active.tls --authorized
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.headers --authorized
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.tech --authorized
reconforge scan example.com -m active.tech -m vuln.cve --authorized
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.methods --authorized
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.crawl --authorized
reconforge scan example.com -m fuzz.discovery --authorized
reconforge scan example.com -m fuzz.backups --authorized
reconforge scan example.com -m fuzz.params --authorized
reconforge scan example.com -m fuzz.api --authorized
reconforge scan example.com -m fuzz.vhosts --authorized
reconforge scan example.com -m fuzz.graphql --authorized
reconforge scan example.com -m fuzz.js --authorized
reconforge scan example.com -m fuzz.recursive --authorized
reconforge scan example.com -m example.my_module --allow-plugin my-package
```

The CLI exposes environment/configuration inspection, workspace lifecycle, the
`scan` workflow, bounded subdomain discovery (including opt-in recursion),
deterministic merge and confidence scoring, scope-checked HTTP alive checks, a
bounded TCP connect port scanner, conservative service identification, bounded
HTTP probing, TLS posture analysis, network-free security header analysis,
scoped technology fingerprinting, scope-limited HTTP method checks, a bounded
same-scope crawler, bounded content discovery with soft-404 calibration,
bounded backup-file discovery, query-parameter discovery with baseline and
control comparison, virtual-host discovery, GraphQL endpoint detection with
opt-in introspection, static JavaScript endpoint extraction, recursive
directory discovery, public GitHub and cloud repository intelligence, NVD CVE
correlation, operator-supplied Nuclei templates, configuration analysis,
versioned reports in JSON/Markdown/HTML/CSV, deterministic scan comparison,
confirmed workspace retention cleanup, optional external-tool detection and
adapters (Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF, Nuclei) with a
`doctor --tools` capability matrix, and opt-in digest-allowlisted plugins.
`workspace export` remains deferred, and
there are no standalone `passive`, `active`, `subdomains`, `osint`, or `fuzz`
subcommand groups yet. See [docs/PASSIVE.md](docs/PASSIVE.md) for the passive modules,
[docs/OSINT.md](docs/OSINT.md) for GitHub intelligence,
[docs/VULN.md](docs/VULN.md) for CVE lookup and technology correlation,
[docs/SUBDOMAINS.md](docs/SUBDOMAINS.md) for subdomain discovery, wildcard
filtering, permutations, recursion, merge, and alive checks,
[docs/ACTIVE.md](docs/ACTIVE.md) for active reconnaissance, port scanning,
service identification, HTTP probing, TLS analysis, header analysis, technology
fingerprinting, method checks, and crawling, [docs/FUZZ.md](docs/FUZZ.md)
for content discovery, wordlists, and soft-404 handling,
[docs/PLUGINS.md](docs/PLUGINS.md) for plugin trust and manifests, and
[docs/PACKAGING.md](docs/PACKAGING.md) for man page, completions, and distro
installation notes.

---

## Legal and ethical use

ReconForge is intended **only** for systems you own or have explicit, written
authorization to test. Using reconnaissance tools against third-party systems
without permission may be illegal in your jurisdiction and is contrary to the
project's purpose.

By using this software you agree that:

- You are responsible for confirming authorization and for complying with the
  law, your employer's policies, and the target program's rules.
- Scope enforcement in the tool is a safety aid, **not** a substitute for
  authorization, contracts, or judgement.
- The maintainers accept no liability for misuse or damage.

See [docs/SECURITY.md](docs/SECURITY.md) for the full security model.

---

## Why ReconForge

- **Native first.** Passive DNS, RDAP, certificate transparency, scoped HTTP
  probing, and TLS inspection work without external binaries.
- **Scope is enforced, not implied.** Every active request and every redirect
  hop is validated against an immutable scope object. Discovered assets never
  expand the authorized scope automatically.
- **Resumable by design.** Scans, assets, and module state are persisted in
  SQLite, so interrupted work can continue instead of starting over.
- **One result contract.** Every module returns the same structured envelope,
  which makes storage, deduplication, reporting, and plugins predictable.
- **Conservative defaults.** Low request rates, bounded concurrency, explicit
  authorization confirmation, and an audit trail.
- **Truly free.** Open-source dependencies, public data sources, optional
  free-tier API keys only.

---

## Capability status

| Area | Capabilities | Status |
| --- | --- | --- |
| Foundation | config, logging, scope engine, HTTP/DNS layer, module contract, CLI shell | Phase 1 complete |
| Storage and lifecycle | SQLite migrations, workspaces, profiles, scheduler, resumable engine, audit trail, `scan` command | Phase 2 complete |
| Passive recon | DNS records, DNSSEC, SPF/DKIM/DMARC, certificate transparency, Wayback, RDAP, reverse DNS, ASN, IP intelligence, public email discovery, technology intelligence | Phase 3 complete |
| Subdomains | passive aggregation (crt.sh, Wayback), DNS brute force, permutations, recursive enumeration, target and per-parent wildcard detection and filtering, A/AAAA/CNAME validation, deterministic merge and confidence scoring, scope-checked HTTP alive checks | Phase 4 complete |
| Subdomains, future | standalone permutation/validation modules and shard-level resumption | Backlog |
| Active recon | bounded TCP connect port scanning, conservative port-map/TLS/HTTP service identification, single-request HTTP probing with titles, curated headers, and response hashes, TLS certificate/protocol/expiry analysis, network-free security header analysis, scoped technology fingerprinting, scope-limited method checks, a bounded same-scope crawler, and optional Playwright screenshots | Phase 5 complete |
| Active recon, future | authenticated sessions, full-page and video capture | Backlog |
| Fuzzing | directory and file discovery with wordlists, extensions, and soft-404 calibration; bounded backup-file discovery with sibling and common-name generation; query-parameter discovery with stable baselines and random controls; Swagger/OpenAPI document detection with declared-endpoint recording; Host-header virtual-host discovery pinned to a validated target address; GraphQL endpoint detection with opt-in safe introspection; static JavaScript endpoint extraction; recursive discovery with depth, directory, and candidate caps | Phase 6 complete |
| OSINT | public GitHub and cloud repository search with optional token, public-only metadata, Wikipedia company context, bounded document metadata parsing, historical asset correlation, and opt-in read-only cloud bucket indicators | Phase 7 complete |
| Vulnerability intel | NVD CVE lookup with caching and pacing, optional API key, explicit CVE/CPE support, versioned technology correlation with vulnerable-CPE filtering, CISA KEV metadata, operator-supplied Nuclei templates with digest logging, and configuration analysis for headers, TLS, and exposed files | Phase 7 complete |
| Vulnerability intel, future | broader cross-source exposure correlation | Backlog |
| Reporting | versioned JSON, Markdown, self-contained HTML, and formula-guarded CSV reports; redaction; deterministic scan comparison; confirmed retention cleanup with optional `VACUUM` | Phase 8 complete |
| Reporting, future | PDF reporting and `workspace export` | Backlog |
| Integrations | shared bounded runner, adapters for Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF, Nuclei, and `doctor --tools` capability matrix | Phase 9 complete |
| Plugins | disabled-by-default entry-point discovery, manifest and API checks, distribution digest allowlisting, one-run `--allow-plugin`, audit events | Phase 9 complete |
| Packaging | man page, Bash/Zsh/Fish completions, distro install notes, sdist manifest | Phase 9 complete |
| Release 1.0 | frozen 1.x API and migration notes, complete CLI/config/module/plugin docs, worked local-lab walkthrough, security review with fixes, reproducible benchmarks, SBOM/checksum/install-verification tooling, changelog, contributor guide, issue and PR templates, version `1.0.0` | Phase 10 preparation complete; Kali/Debian/Parrot install verification, signed `v1.0.0` tag, hosted private security channel, and maintainer sign-off pending |

The foundation, storage, passive-recon, subdomain, active-recon,
TCP port-scanning, `fuzz`, OSINT, vulnerability-intelligence, reporting,
integration, plugin, packaging, and release-preparation rows are implemented.
Backlog and planned rows above are not feature claims. Final release actions
that require other environments or maintainer credentials remain explicitly
pending in [docs/RELEASE.md](docs/RELEASE.md).

---

## Command interface

Available now:

```text
reconforge config     Inspect and validate configuration
reconforge doctor     Check dependencies, tools, connectivity, and config
reconforge version    Print version and build information
reconforge workspace  Create, list, inspect, select, update, remove, and clean up workspaces
reconforge scan       Run a profile, or selected modules, against a target
reconforge report     Generate reports and compare scans
```

The remaining command surface is the design contract for later phases and is
shown for review, not as a claim:

```text
reconforge passive    Passive reconnaissance only
reconforge active     Active reconnaissance (requires authorized scope)
reconforge subdomains Subdomain enumeration
reconforge osint      Open-source intelligence
reconforge fuzz       Content, parameter, and API discovery
```

Example of the scanning and reporting workflow:

```bash
reconforge workspace create acme --scope scope.yml --authorization-ref TICKET-42
reconforge scan acme.example --module passive.dns
reconforge scan acme.example --module passive.ct --module passive.wayback
reconforge scan acme.example --module osint.github
reconforge scan acme.example -m active.tech -m vuln.cve --authorized
reconforge subdomains --workspace acme --domain acme.example --bruteforce  # planned
reconforge active    --workspace acme --authorized            # planned
reconforge --workspace acme report generate --format html --output report.html
reconforge --workspace acme report compare --baseline scan_a --current scan_b
reconforge --workspace acme workspace cleanup --older-than-days 30 --confirm
```

---

## Architecture at a glance

```text
CLI (Typer + Rich)
   |
Core engine (scheduler, profiles, cancellation, checkpoints)
   |
Module manager / registry  -->  BaseModule implementations
   |                                  (passive, active, subdomains, osint, fuzz)
Scope guard  <-->  Network layer (HTTPX, dnspython, rate limiter)
   |                       |
   |                       +--> optional external tools (subprocess)
   |
Storage (SQLite)  -->  Reporting (JSON / Markdown / HTML / CSV)
```

Design details, the module contract, the result envelope, the storage schema, and
scope semantics are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Installation

Target platforms: Kali Linux, Ubuntu, Debian, Parrot OS, and compatible
distributions with Python 3.12+.

The console entry point is available after installation. A source checkout can
be installed in editable mode:

```bash
git clone <repository-url> reconforge
cd reconforge
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
reconforge --help
```

Optional extras:

```bash
pip install -e ".[browser]"   # Playwright-based screenshots
playwright install chromium
```

Screenshots stay disabled until `browser.enabled: true` (or
`RECONFORGE_BROWSER_ENABLED=1`). Without the extra or browser binaries,
`active.screenshots` skips cleanly.

---

## Documentation

| Document | Purpose |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, contracts, schema, design decisions |
| [docs/CLI.md](docs/CLI.md) | Implemented commands, options, and exit codes |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Configuration schema, environment variables, paths, scope policy |
| [docs/WORKSPACES.md](docs/WORKSPACES.md) | Workspace lifecycle, files, selection, and scope updates |
| [docs/PASSIVE.md](docs/PASSIVE.md) | Passive modules, provider behavior, data sources, and quotas |
| [docs/OSINT.md](docs/OSINT.md) | Public GitHub intelligence, optional token, and OSINT limits |
| [docs/SUBDOMAINS.md](docs/SUBDOMAINS.md) | Subdomain aggregation, brute force, wildcard filtering, and limits |
| [docs/FUZZ.md](docs/FUZZ.md) | Content discovery, wordlists, and soft-404 calibration |
| [docs/STORAGE.md](docs/STORAGE.md) | SQLite schema, migrations, deduplication, checkpoints, audit |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Phased delivery plan and exit criteria |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, scope enforcement, reporting policy |
| [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) | Dependency licences and third-party tool notes |
| [docs/API.md](docs/API.md) | Frozen 1.x public API contract |
| [docs/MIGRATION.md](docs/MIGRATION.md) | Migration notes for the 1.0.0 release |
| [docs/MODULES.md](docs/MODULES.md) | Built-in module catalogue, dependencies, and config |
| [docs/PLUGINS.md](docs/PLUGINS.md) | Plugin manifests, trust, and loading behaviour |
| [docs/LAB_WALKTHROUGH.md](docs/LAB_WALKTHROUGH.md) | Worked loopback-only local lab walkthrough |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | 1.0 security review findings and residual risks |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Reproducible benchmark methodology and recorded results |
| [docs/INSTALL_VERIFICATION.md](docs/INSTALL_VERIFICATION.md) | Linux clean-install verification matrix |
| [docs/RELEASE.md](docs/RELEASE.md) | Release runbook, checklist, and sign-off record |
| [CHANGELOG.md](CHANGELOG.md) | Notable changes by release |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, quality gates, and contribution process |
| [AGENTS.md](AGENTS.md) | Contributor and AI-agent working rules |

---

## Development

```bash
ruff check .
ruff format --check .
mypy src
pytest -q
```

Quality gates: type hints, enforced linting, unit tests for every core module,
integration tests for important workflows, and mocked external APIs. Network
tests are opt-in.

---

## Contributing

Contributions are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and
[docs/SECURITY.md](docs/SECURITY.md) first. Every pull request must include
tests and documentation, and must not include exploitation or credential-attack
functionality. Security vulnerabilities must not be reported in public issues;
see [docs/SECURITY.md](docs/SECURITY.md) for the current private reporting
status.

---

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and
[docs/THIRD_PARTY.md](docs/THIRD_PARTY.md).

ReconForge is an independent project. It is not affiliated with, endorsed by, or
sponsored by any other reconnaissance framework, vendor, or tool named in this
repository. Third-party tool names are used only to describe optional,
interoperable integrations.
