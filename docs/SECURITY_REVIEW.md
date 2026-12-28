# Security Review — Release 1.0

Date: 2026-12-28

This review covers the three areas required by Phase 10 of
[ROADMAP.md](ROADMAP.md): scope enforcement, subprocess handling, and report
output. It is a code and test review of the repository tree (based on
`8dc1606` plus the fixes recorded below), not a penetration test of a deployed
release or of third-party tools. Findings are recorded with their status;
residual risks are listed explicitly and are also reflected in
[SECURITY.md](SECURITY.md).

## Method

- Read the enforcement paths end to end: scope parsing/matching/resolution
  (`scope/`), the scoped HTTP client and rate limiter (`net/`), provider
  transport (`providers/http.py`), external-tool runner/adapters
  (`integrations/`), plugin trust/loading (`plugins/`), workspace cleanup
  (`core/workspaces.py`, `storage/retention.py`), and every report renderer
  (`reporting/`).
- Compared documented claims in `docs/SECURITY.md` against implemented
  behaviour and corrected statements that overstated the implementation.
- Ran the offline test suite (`pytest -q -m "not network and not external_tool"`)
  and added regression tests for each code defect fixed.
- No live target or third-party binary was probed during this review; network
  and external-tool paths were exercised through fakes/mocks.

## Findings

### SR-01 — DNS rebinding after scope validation (High, fixed)

**Where:** `src/reconforge/net/client.py` (`ScopedHttpClient.request`).

**Issue:** For ordinary scoped requests, `ScopeGuard.require_url()` validated the
hostname and all resolved addresses, but the request was then sent to the
original URL and HTTPX resolved the hostname again. A DNS answer that changed
between validation and connect could therefore reach an address that was never
validated (a DNS-rebinding bypass of the address scope check). Redirect hops had
the same window on each hop.

**Fix:** Each hop now resolves and validates through `ScopeGuard.require_url()`,
then connects to a validated address literal via `_pinned_url()` while keeping
the logical URL as the request identity. The logical `Host` header (including
non-default ports) is set when the caller did not supply one, and TLS SNI is
preserved for the logical hostname. Caller-supplied `Host` is dropped together
with the other sensitive headers on cross-origin redirects and recomputed per
hop. Explicit pinned requests (`address=` / `require_pinned`) keep their
existing validated semantics.

**Regression coverage:** `tests/test_http_client.py` — hostname requests connect
to a validated address with logical `Host` and SNI and resolve once; redirect
hops are pinned and revalidated per hop; non-default ports stay in `Host`;
cross-origin redirects recompute `Host`.

### SR-02 — Uncaught exception on crafted Nmap XML port IDs (Low/Medium, fixed)

**Where:** `src/reconforge/integrations/adapters.py` (`_parse_nmap_xml`).

**Issue:** Untrusted Nmap XML is size-capped and rejects DTD/entity
declarations, but a `portid` attribute containing more than Python's
integer-string conversion limit (or non-ASCII digits accepted by `.isdigit()`)
caused `int()` to raise `ValueError` instead of being counted as malformed
output. A malicious or corrupt tool result could abort the parser rather than
being skipped.

**Fix:** Accept only 1–5 ASCII digits before converting, and catch `ValueError`
around XML parsing as a malformed document.

**Regression coverage:** `tests/test_integrations_adapters.py` —
`test_nmap_parser_handles_oversized_numeric_and_unicode_port_ids`.

### SR-03 — CSV formula guard missed non-ASCII leading whitespace (Low, fixed)

**Where:** `src/reconforge/reporting/csv_export.py` (`guard_formula`).

**Issue:** The guard only stripped space, tab, CR, and LF before checking for
formula prefixes; other Unicode whitespace was not considered. The guard also
uses report-redacted text, so this was a defense-in-depth gap rather than a
confirmed exploit path.

**Fix:** Use `str.lstrip()` for the leading-whitespace check and cover a
non-ASCII whitespace case in tests (`tests/test_reporting.py`).

### SR-04 — Security documentation overstated several controls (fixed)

**Where:** `docs/SECURITY.md`.

The review found and corrected these inaccuracies:

- Claimed an optional OS keyring and that `config validate` warns on raw secrets
  in config files. Neither exists; secrets are environment-backed via
  `token_env`, and `config validate` checks structure/types only.
- Claimed every denial (including runtime redirect/DNS denials and tool-output
  rejections) is audit-logged. Plan-time/authorization denials are audited;
  runtime module denials surface as module errors/results and adapter rejections
  are counted in the adapter result.
- Claimed cached provider bodies are redacted. Cache payloads are public
  provider data stored as JSON with TTL; cache keys are hashed and exclude
  headers/secrets.
- Implied `http.verify_tls: false` is separately audited and referenced a
  non-existent `--insecure-tls` flag; corrected to the actual configuration key.
- Listed crawl/fuzz limits and audit event names that did not match code defaults
  and recorded events.
- Claimed decompression/zip-bomb handling that is not implemented as a separate
  guard; documented the actual bounded-chunk response reading and parser caps.
- Noted the Markdown inline-code backtick formatting nuance without changing the
  HTML-escaping guarantee.

## Verified controls

### Scope enforcement

- Default-deny matching: deny rules win; domain matching is exact/dot-boundary
  suffix matching; scheme, port, and HTTP method allowlists are intersected in
  `ScopeMatcher.check_url()`.
- Private, loopback, link-local, multicast, reserved, and cloud metadata
  addresses are denied unless explicit lab mode (`allow_private_addresses`) and
  a matching allowed CIDR permit them; `ScopeMatcher.check_ip` checks metadata
  first and applies deny networks before allow rules.
- Every resolved address for a hostname must pass `check_resolved`; empty
  resolution fails closed (`DNS_FAILURE`).
- `ScopedHttpClient` validates every hop, refuses HTTPS→HTTP downgrades by
  default, caps redirects, drops sensitive headers and caller `Host` on
  cross-origin redirects, converts 301/302/303 non-GET/HEAD to GET while
  stripping body headers, bounds response bodies as chunks are read, and uses
  the shared rate limiter. Target URLs with embedded credentials are rejected by
  `normalize_url`.
- Explicit pinned requests (`require_pinned`) validate both the logical URL and
  that the pinned literal is one of the host's resolved (and scope-validated)
  addresses.
- Provider transport is separate from target transport: HTTPS-only, strict
  host allowlist, no redirects, bounded bodies, shared limiter, credentials only
  in headers; it does not perform target-scope resolution because provider hosts
  are fixed infrastructure.
- Evidence: `tests/test_scope_matcher.py`, `tests/test_scope_guard.py`,
  `tests/test_scope_models.py`, `tests/test_http_client.py`,
  `tests/test_providers.py` (offline mocks).

### Subprocess handling

- Only `asyncio.create_subprocess_exec` is used with argument arrays; no shell.
- `ToolSpec` validation rejects binary names containing path separators; binary
  paths come from `shutil.which` on the operator's `PATH`.
- Arguments are validated as strings, capped (256 args × 4096 chars), and NUL
  bytes are rejected. Adapter options reject leading `-` targets and control
  characters; ports are bounded integers; wordlist/template paths are
  operator-supplied trusted configuration.
- Each run has a bounded timeout (default 300 s, max 3600 s), minimal environment
  (no inherited `RECONFORGE_*` secrets), temporary working directory, and
  separate stdout/stderr byte caps (4 MiB default, 64 KiB for version probes).
- POSIX runs start a new session and kill the process group on timeout or
  cancellation; cancellation before spawn does not start a process.
- Audit metadata includes bounded argv and outcome counts, not raw stdout/stderr.
- Output parsers treat tool output as untrusted: JSONL record/line caps, JSON
  error/recursion handling, Nmap XML 8 MiB cap and DTD/entity rejection, bounded
  string/URL fields, numeric range checks, and a fail-closed scope callback
  (`scope_check` exceptions reject the record). Missing/unsupported tools skip
  cleanly unless required.
- Evidence: `tests/test_integrations_tools.py`,
  `tests/test_integrations_adapters.py`, `tests/test_doctor.py`,
  `tests/test_cli_scan.py`.

### Report output

- The report builder and comparison builder copy stored values through
  `redact_report_text` / `redact_value`: ANSI/control stripping, credential
  shapes (`Bearer`, assignment, sensitive query parameters), sensitive mapping
  keys (including nested evidence/metrics), and 4096-character bounds. The
  builder reads through async `Storage` and does not mutate scan state.
- Renderers share the redacted `ReportDocument`: JSON is sorted/versioned; HTML
  uses autoescaped Jinja2 with `StrictUndefined`, a restrictive CSP meta tag, no
  scripts, and no remote assets; Markdown escapes HTML/brackets/pipes and
  collapses newlines; CSV guards formula-leading cells (including leading
  whitespace).
- `write_atomic` writes in the destination directory, fsyncs, replaces
  atomically, and applies mode `0600` on POSIX; existing files require `--force`.
  Streaming to stdout does not write a file or report row.
- Retention cleanup previews by default, requires `--confirm` to delete, keeps
  audit rows, and removes report files only when their resolved path is inside
  `<workspace>/reports/` (symlinks are resolved and confined).
- Evidence: `tests/test_reporting.py`, `tests/test_report_comparison.py`,
  `tests/test_cli_report.py`, `tests/test_workspaces.py`.

## Residual risks and limitations

These are known, documented limitations rather than hidden assumptions:

1. **Runtime scope denials are not separately audit-logged.** Plan-time and
   authorization denials are audited; per-request denials inside modules raise
   `ScopeViolation` and appear in module errors/results. Tool out-of-scope
   counts appear in `AdapterResult` but are not audit events. Operators relying
   on audit reconstruction should retain module results/logs as well.
2. **Audit files are not signed or tamper-evident.** Integrity relies on
   filesystem permissions (`0700` directory, `0600` files) and backups.
3. **Plugins run in-process and unsandboxed.** They are disabled by default,
   digest-allowlisted or explicitly allowed for one run, and must be reviewed by
   the operator; process isolation is deferred.
4. **Provider transport relies on TLS and host allowlists, not DNS pinning.**
   Provider hosts are fixed trusted infrastructure with certificate
   verification; a local DNS/TLS compromise is outside the model.
5. **No OS keyring or automatic secret scan of config files.** Use environment
   variables for credentials and protect config files; `config validate` checks
   schema only.
6. **Cached provider payloads are stored as returned** (public provider data)
   in SQLite under the same directory permissions; reports redact independently.
7. **Markdown inline-code formatting:** backticks in evidence JSON are not
   backslash-escaped inside inline code spans. HTML is escaped, so this is a
   formatting edge, not script/HTML injection.
8. **External tool adapters are not invoked by built-in modules yet.** They are
   available through `doctor --tools` detection and `ExecutionContext.tools` for
   trusted plugins/callers; operator-supplied wordlist/template paths are
   trusted.
9. **OS scope:** Linux is the target platform; Windows-only test runs do not
   validate POSIX permission, signal, or process-group behaviour.

## Verification summary

- Security-focused suites: `tests/test_http_client.py`,
  `tests/test_scope_guard.py`, `tests/test_scope_matcher.py`,
  `tests/test_scope_models.py`, `tests/test_integrations_tools.py`,
  `tests/test_integrations_adapters.py`, `tests/test_reporting.py`,
  `tests/test_report_comparison.py`, `tests/test_cli_report.py`,
  `tests/test_workspaces.py`, `tests/test_plugins.py`.
- Linters/type checks: `ruff check .`, `ruff format --check .`, `mypy src`.
- Final full-suite result is recorded in the release checklist.
  At the time of this review the offline suite passed: 941 passed, 1 deselected
  (network), on WSL Ubuntu with Python 3.12.16.

**Conclusion:** After fixing SR-01 (high) and the low/medium hardening items,
no known high-severity security defects remain in the reviewed areas. The
residual risks above are documented and should be re-evaluated before the
signed 1.0.0 tag.
