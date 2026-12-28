# Security Policy and Security Model

ReconForge is a dual-use reconnaissance framework. This document defines how the
tool protects its operator, the targets it is authorized to touch, and the
integrity of its own results. It also explains how to report a vulnerability in
ReconForge itself.

---

## 1. Supported versions

| Version | Status | Security support |
| --- | --- | --- |
| `1.0.x` | Current stable release line | Security fixes applied to the latest `1.0.x` release |
| `0.1.x` | Unreleased development snapshot | Not supported |
| `< 0.1` | Does not exist | Not applicable |

ReconForge `1.0.0` is the first stable release. The release tree is prepared,
but the signed `v1.0.0` tag and public hosting are maintainer actions still
recorded as pending in [RELEASE.md](RELEASE.md). Security fixes are applied to
the latest release line; older lines may be asked to upgrade. See
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) for the 1.0 review and its documented
residual risks.

---

## 2. Reporting a vulnerability in ReconForge

**Do not open a public issue for a security defect.**

Once the repository is hosted publicly, report vulnerabilities through the
host's private security advisory mechanism (for example, GitHub Security
Advisories). No public hosting remote or dedicated security contact address is
configured in this tree yet; the project owner must enable private vulnerability
reporting and publish a contact address before tagging `1.0.0`. Until then,
coordinate with the repository owner directly and privately rather than opening
a public issue.

Please include:

- Affected version or commit.
- A minimal reproduction (configuration, command, and observed behaviour).
- Impact assessment: scope bypass, credential exposure, code execution,
  data corruption, report injection, denial of service, and so on.
- Whether the issue affects the operator, an authorized target, or stored data.
- Any suggested fix or mitigation.

Maintainer commitments:

- Acknowledge receipt within 3 business days.
- Triage and provide a remediation plan within 10 business days.
- Credit the reporter in the advisory unless anonymity is requested.
- Coordinate disclosure, with a default target of 90 days after triage, sooner
  if a fix ships and users can upgrade.
- Never ask a reporter to test against systems they do not own.

**Out of scope for vulnerability reports:** missing features, results produced by
third-party tools or public APIs, and issues that require the operator to
disable documented safety controls.

---

## 3. Threat model

### Assets to protect

1. **Operator credentials** — API keys, tokens, and authorization references.
2. **Scan data** — customer domains, discovered assets, findings, and reports.
3. **Target systems** — availability and integrity of authorized targets.
4. **Result integrity** — reports must not be silently manipulated or inflated.
5. **The operator's host** — no code execution or data exfiltration via crafted
   target responses, tool output, or plugins.

### Adversaries and threats

| Adversary | Capability | Primary threats |
| --- | --- | --- |
| Malicious target | Controls HTTP responses, TLS certificates, DNS records, HTML/JS/JSON | Parser exploitation, terminal escape injection, report XSS, SSRF via redirects, DNS rebinding, resource exhaustion |
| Malicious public provider | Returns crafted or oversized data | Parser abuse, poisoning results, tracking the operator |
| Malicious plugin | Runs arbitrary code if trusted | Full compromise — hence disabled by default and digest-checked |
| Supply-chain attacker | Compromises a dependency or optional tool | Code execution, credential theft |
| Local attacker | Access to the operator's filesystem | Reading scan data, modifying reports, stealing cached data |
| Careless operator | Misconfigures scope or confirms authorization incorrectly | Unauthorized scanning, legal exposure |
| ReconForge itself | Bugs in scope enforcement | Out-of-scope traffic, data leakage |

### Explicit non-defence

ReconForge does not defend against a compromised operating system, a malicious
Python interpreter, a compromised dependency that is pinned but tampered with
locally, or an operator who intentionally bypasses the tool and scans manually.
It is not an anonymity tool and does not hide the operator's source address.

---

## 4. Authorization model

ReconForge assumes **default deny** for active operations.

### Requirements for active work

1. A workspace with a valid `scope.yml` containing at least one allowed domain
   or CIDR.
2. An explicit authorization confirmation for the current command
   (`--authorized` flag and/or interactive confirmation, non-interactive only
   with the flag).
3. A free-form authorization reference where available (program name, ticket,
   contract ID). It is recorded in the audit log.
4. The scope digest and confirmation are written to the audit log before the
   first active request.

Without these, active commands exit with code `3` and send no traffic.

### What authorization does not mean

- Confirming once does not authorize future scans of different targets.
- A discovered asset is not automatically in scope.
- A redirect is not an excuse to leave scope.
- A shared IP or CDN hostname does not make sibling domains in scope.

### Separation of passive and active

Passive modules query third-party public sources about a target; they do not
contact the target directly. They still require a named target and are logged,
because queries can reveal the target's name to providers. Active modules
contact the target and therefore require the full authorization flow.

The CLI never infers "active" from a module name alone: the module declares
`requires_authorization`, and the engine enforces it.

---

## 5. Scope enforcement details

- Domain matching uses exact or dot-boundary suffix matching; no substring
  matching.
- Deny rules always override allow rules.
- IP targets are checked against allowed CIDRs; hostnames are checked against
  allowed domains **and** their resolved addresses.
- Ports, schemes, and HTTP methods are intersected with allowed sets. A module
  cannot upgrade to a method the scope forbids.
- Redirects are followed manually: each hop is resolved and re-validated.
  Cross-origin redirects drop sensitive headers. HTTPS-to-HTTP downgrades are
  refused by default. Redirect count is capped.
- Before connecting, every resolved address is validated and the TCP connection
  is pinned to one validated address literal for each hop while the logical URL
  remains authoritative for `Host` and TLS SNI. A second DNS answer cannot swap
  in a forbidden address (DNS rebinding).
- Loopback, link-local, private, multicast, and reserved ranges are denied by
  default. `169.254.169.254` (cloud metadata) is always denied.
  Private ranges are permitted only in explicit lab mode
  (`allow_private_addresses: true`) and still require a matching CIDR.
- External tool adapters accept a fail-closed scope callback and discard
  out-of-scope parsed records, reporting the count in the adapter result.
- Plan-time target/scope denials (`scan.denied`) and missing authorization
  (`authorization.denied`) are audit-logged with the reason. Runtime per-request
  denials (redirect hops, DNS answers, method/port checks inside modules) raise
  `ScopeViolation` and surface through module errors/results instead of separate
  audit events in 1.0; out-of-scope external-tool records are counted in the
  adapter result. This is a documented limitation.

Failures are **fail-closed**: if scope cannot be determined (DNS failure,
malformed URL, ambiguous suffix), the request is not sent.

### Wildcards and public suffixes

Wildcard scope entries such as `*.example.com` are expanded to a suffix rule and
never to the public suffix itself. Scope entries are validated against a public
suffix list to reject `*.com`-style overreach. IDNA normalization is applied
before comparison.

---

## 6. Safe defaults

| Control | Default | Configurable |
| --- | --- | --- |
| HTTP methods | `GET`, `HEAD` | Yes, within scope allowlist |
| Global request rate | 2 requests/second | Yes, bounded by profile caps |
| Per-host rate | 1 request/second | Yes |
| Concurrency | 8 | Yes, bounded |
| Connect/read timeout | 10 s | Yes |
| Redirects | Manual, max 5 | Yes |
| TLS verification | Enabled | Yes (`http.verify_tls`; disabling is an explicit operator choice and is not separately audit-logged) |
| Private addresses | Denied | Lab mode only |
| Response body cap | 10 MiB | Yes |
| Subprocess timeout | Per-tool, default 300 s | Yes |
| Crawl depth/pages | 2 / 50 (hard cap 500 pages, depth 5) | Yes |
| Fuzz recursion | 1 level / 10 directories / 500 candidates (hard caps 3 / 50 / 5000) | Yes |
| Data retention | Keep until deleted; cleanup previews without confirmation | Yes (`storage.retention_days`, `workspace cleanup --confirm`) |
| Telemetry | None | Not available |

Profiles may lower these limits freely and raise them only up to hard caps
defined in code. The `deep` profile still bounds rates and concurrency.

---

## 7. Data protection

- Data directory: `0700`. On POSIX the main SQLite database and audit JSONL
  file are created with `0600`; SQLite WAL/SHM sidecar files rely on the
  `0700` data directory for protection. Workspace files are written `0600`.
- Reports are written atomically with `0600` by default and never world-readable.
- Scan data may contain sensitive customer information; operators must protect
  workspaces and reports like any other engagement artifact.
- No telemetry, analytics, crash reporting, or phone-home behaviour exists or
  will be added.
- Provider responses are cached locally in the workspace SQLite cache table with
  a TTL to reduce third-party exposure and quota use. Cache keys are SHA-256
  digests of method, URL, and credential-mode discriminator (never headers or
  secret values); cached provider bodies are public-source data and are not
  passed through report redaction.
- Deleting a workspace removes its rows; file artifacts are removed only after
  explicit confirmation. Retention cleanup previews by default, deletes only with
  `--confirm`, never deletes audit records, and removes report files only when
  their recorded path resolves inside `<workspace>/reports/`. Secure deletion on
  modern filesystems (SSD, CoW) cannot be guaranteed and is documented as such.
- Reports can be exported, copied, and committed by the operator. ReconForge
  cannot prevent that; `.gitignore` excludes common output paths by default.

---

## 8. Secret handling

- Provider secrets are read from environment variables named by each provider's
  `token_env` entry. There is no OS keyring integration in 1.0. Secrets are
  never accepted as command-line arguments (which leak via process listings and
  shell history).
- Config files hold only environment-variable names, never raw provider tokens.
  `reconforge config validate` validates structure and types; it does not scan
  free-form configuration values for secret-shaped strings, so operators must
  not place raw credentials in free-form fields. `reconforge config show` and
  config dumps redact sensitive keys.
- `Secret` values render as `***` in `str()`/`repr()`, audit records, and report
  rendering redacts credential shapes. Arbitrary exception tracebacks are not a
  general secret boundary; avoid embedding raw secrets in custom exception
  messages.
- Provider credential headers are not included in cache keys. There is no
  separate audit event for provider credential use in 1.0; credential values
  are never written to audit records or reports by ReconForge.
- Tests use obvious dummy values and never real credentials.

---

## 9. Logging and audit integrity

- Operational logs are for humans; audit records are append-only JSONL plus
  database rows.
- Audit events include: `workspace.created`, `workspace.selected`,
  `workspace.scope_updated`, `workspace.deleted`, `workspace.cleanup`;
  `scan.started`, `scan.resumed`, `scan.denied`, `scan.completed`;
  `authorization.confirmed`, `authorization.denied`; `module.completed`,
  `module.failed`, `module.cancelled`; `plugin.loaded`, `plugin.refused`;
  `report.generated`, `report.compared`. General configuration-file changes are
  not separately audited; workspace scope changes are (`workspace.scope_updated`).
  Runtime redirect/DNS/method denials surface as module errors/results rather
  than standalone audit events.
- Records use UTC ISO-8601 timestamps, scan ID, actor (`local` unless a future
  multi-user mode exists), action, target, decision, and reason.
- Logs never include response bodies, credentials, or full query strings for
  parameters that look sensitive.
- Terminal output sanitizes control characters from untrusted strings (titles,
  banners, headers) to prevent ANSI escape injection into the operator's
  terminal.
- Audit files are not cryptographically signed in 1.0; integrity depends on
  filesystem permissions and backups. This is documented rather than implied.

---

## 10. Subprocess and external tool safety

- `shell=False` always; arguments are passed as arrays.
- Binaries are resolved by name via `shutil.which`; `ToolSpec` rejects binary
  names containing path separators, so callers cannot pass an arbitrary binary
  path. The operator's `PATH` remains part of the trusted environment.
- Each invocation has a timeout, a bounded environment, a temporary working
  directory, and stdout/stderr size caps.
- Cancellation terminates the process group, not just the parent.
- Output is parsed as untrusted data: JSON/XML shape checks, record and
  byte-size caps, line-length caps, no `eval`, no dynamic imports from output.
- Tool versions are probed and recorded. Unsupported versions produce a warning
  and, where parsing would be unsafe, skip the capability.
- Tools are never bundled, downloaded, or auto-installed by ReconForge.
- Licences of optional tools differ; invoking a separate process does not make
  ReconForge a derivative work, but operators are responsible for complying with
  each tool's licence.
- Implementation details: `integrations.tools.ToolRunner` spawns binaries with
  `asyncio.create_subprocess_exec`, starts a new POSIX session, kills the
  process group on timeout or cancellation, uses a temporary working directory
  with a minimal environment, and caps each stream (4 MiB default, 64 KiB for
  version probes). Adapters in `integrations.adapters` validate targets and
  options, reject XML DTD/entity declarations, cap parsed records, skip
  malformed records including oversized numeric fields, and re-check parsed
  hosts with a fail-closed scope callback. Missing or unsupported tools skip
  cleanly unless a caller explicitly requires them. Built-in modules do not
  invoke these adapters yet; they are exercised by `doctor --tools` detection
  and exposed through `ExecutionContext.tools` to trusted plugins and callers.
  Operator-supplied wordlist/template paths are trusted configuration.

---

## 11. Plugin trust

- Plugins are disabled by default.
- Enabling requires an explicit allowlist entry with a SHA-256 digest of the
  installed package distribution, or a one-run `--allow-plugin` flag.
- The plugin must declare an API version compatible with the running core, a
  module class, and requested permissions.
- Trust decisions and digests are audit-logged as `plugin.loaded` and
  `plugin.refused` events written to the workspace audit trail by `scan`.
- In-process plugins run with full process privileges. This is documented as a
  trust boundary, not a sandbox. Do not enable plugins you did not review.
  Process isolation and resource limits are deferred and not claimed.
- ReconForge never auto-installs or auto-updates plugins.
- Implementation details: the digest is SHA-256 over sorted POSIX-style relative
  paths, a NUL separator, file bytes, and a trailing NUL, excluding `.pyc` files
  and `__pycache__`. Entry-point metadata is inspected and the digest computed
  before the entry point is imported. Manifest validation enforces API version
  1, `min_reconforge`, known permissions, `network` permission when
  `requires_network` is true, and the `BaseModule` contract. See
  [PLUGINS.md](PLUGINS.md).

---

## 12. Supply chain

- Core dependencies are permissively licensed and documented in
  `docs/THIRD_PARTY.md`.
- Direct dependencies use compatible version ranges. The 1.0 release does not
  ship a lock file or hash-pinned requirement set; dependency versions are
  resolved from the configured package index at install time.
- No hosted CI workflow is configured in this repository yet. The local gates
  required before tagging (`ruff`, `ruff format --check`, `mypy src`, offline
  tests, install verification, and benchmarks) are recorded in
  [RELEASE.md](RELEASE.md).
- Release artifacts are covered by a SHA-256 `SHA256SUMS` manifest produced by
  `scripts/checksums.py`, and a CycloneDX JSON SBOM produced from a clean
  runtime install by `scripts/sbom.py`; see [RELEASE.md](RELEASE.md). A separate
  automated dependency-vulnerability audit is not part of the 1.0 tooling.
- Release tags are intended to be signed by the maintainer with `git tag -s`;
  the current status is recorded in [RELEASE.md](RELEASE.md).
- No post-install scripts are used by the ReconForge package itself.

---

## 13. Output and report safety

- All report and comparison data passes through a redaction pass that strips ANSI
  escapes and control characters, redacts credential-shaped values, sensitive
  mapping keys, and sensitive URL query parameters, and bounds strings to 4096
  characters before rendering.
- HTML reports autoescape all dynamic values with strict undefined handling and
  include a restrictive Content Security Policy meta tag (`default-src 'none'`
  with inline styles only). They contain no scripts and load no remote assets.
- Markdown reports escape HTML/bracket syntax and table-breaking pipes, collapse
  line breaks, and never emit raw HTML. Evidence JSON is rendered inside inline
  code spans; backticks inside evidence are not additionally backslash-escaped,
  which can affect Markdown formatting but cannot inject HTML or scripts.
- CSV exports guard against formula injection by prefixing cells that begin with
  `=`, `+`, `-`, `@`, tab, CR, LF, or leading Unicode whitespace variants.
- JSON report documents are schema-versioned (`kind` and `schema_version`) and
  rendered deterministically where no generation timestamp applies (comparisons
  omit `generated_at` entirely).
- Report files are written atomically with mode `0600`; existing files require
  `--force`. Streaming to stdout does not write a file or report row.
- Terminal rendering strips control characters and bounds column widths.
- Findings distinguish observed facts from inference; severity is not a claim of
  exploitability.

---

## 14. Resource limits and denial of service (self-protection)

- Response bodies, headers, redirects, DNS answers, tool output, wordlists, and
  crawl queues are all bounded.
- Parsers have depth, record, and byte-size limits; HTTPX-decoded response bodies
  are counted against `http.max_response_bytes` as chunks are read.
- Rate limits apply globally and per host; retries use backoff with jitter.
- Scans are cancellable; a second interrupt exits immediately.
- Provider quota exhaustion degrades to partial results, never an infinite
  retry loop.

---

## 15. Operator responsibilities

Before every engagement:

1. Confirm written authorization and the exact in-scope assets.
2. Encode that authorization in `scope.yml`; include exclusions for shared
   infrastructure, third-party services, and sensitive hosts.
3. Review the selected profile and request rate; start conservative.
4. Store workspaces and reports in an encrypted location when handling client
   data.
5. Do not enable plugins or disable `http.verify_tls` without a documented reason.
6. Review reports before delivery; automated findings can be wrong.

ReconForge cannot verify that you are authorized. It can only help you stay
inside the scope you declared.

---

## 16. Legal

Reconnaissance activities are regulated differently across jurisdictions.
Unauthorized access, scanning, or data collection may violate computer-misuse
laws, privacy regulations, and contracts. The operator is solely responsible
for lawful use. The Apache-2.0 licence provides the software "as is", without
warranty or liability, as described in `LICENSE`.
