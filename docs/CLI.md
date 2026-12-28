# Command-Line Interface

This document describes the commands that exist in the current tree. Passive
scanning, bounded subdomain discovery (including opt-in recursion), deterministic
merge and confidence scoring, scope-checked HTTP alive checks, a bounded TCP
connect port scanner, conservative service identification, bounded HTTP
probing, TLS posture analysis, network-free security header analysis, scoped
technology fingerprinting, scope-limited HTTP method checks, bounded same-scope
crawling, optional scope-guarded screenshots, bounded content discovery,
backup-file discovery, query-parameter discovery with baseline and control
comparison, API document detection, virtual-host discovery, GraphQL endpoint
detection with opt-in introspection, static JavaScript endpoint extraction,
recursive directory discovery, public GitHub and cloud repository intelligence,
NVD CVE lookup with versioned technology correlation, versioned reports in JSON,
Markdown, HTML, and CSV, deterministic scan comparison, and confirmed workspace
retention cleanup are available; `workspace export` remains deferred and there
are no standalone `passive`, `active`, `subdomains`, `osint`, or `fuzz` command
groups yet.

The entry point is the `reconforge` console script:

```bash
reconforge --help
```

## Global options

Global options must appear **before** the subcommand.

| Option | Meaning |
| --- | --- |
| `--config`, `-c PATH` | Use an explicit YAML configuration file. Missing files are an error. |
| `--workspace`, `-w SLUG` | Use this workspace for the invocation instead of the current pointer. |
| `--json` | Emit machine-readable JSON on stdout. Errors are emitted as JSON on stderr. |
| `--verbose`, `-v` | Enable debug-level logging. |
| `--debug` | Enable debug logging with Rich tracebacks and source paths. |
| `--offline` | Force offline mode for this invocation (highest-precedence override). |

`--config` also reads the `RECONFORGE_CONFIG` environment variable. Logs always
go to stderr so that `--json` output on stdout stays clean.

Examples:

```bash
reconforge --json version
reconforge --config ./reconforge.yml config validate
reconforge --offline doctor --no-tools
reconforge --workspace acme-lab config validate
```

## `reconforge version`

Prints the package version, Python version, platform, and interpreter path.

```bash
reconforge version
reconforge --json version
```

The JSON form has the shape:

```json
{
  "name": "reconforge",
  "version": "0.1.0",
  "python": "3.12.x",
  "platform": "...",
  "executable": "/path/to/python"
}
```

## `reconforge doctor`

Checks the local environment without contacting the network by default.

```bash
reconforge doctor
reconforge doctor --no-tools
reconforge doctor --network
```

Checks:

- Python version (3.12+).
- Target platform (Linux is the supported target; other platforms warn).
- SQLite version.
- Installed runtime dependencies.
- Configuration validity and the sources that contributed to it.
- Data-directory creation and write access.
- Optional external tools (`--tools`, default on; `--no-tools` skips them).
- DNS reachability (`--network`, opt-in).

`--network` performs a single DNS lookup for `example.com`. It is the only
doctor check that leaves the machine.

Exit code is `0` when no check has status `fail`, and `1` otherwise. A missing
optional tool is informational, not a failure.

JSON output:

```json
{
  "ok": true,
  "checks": [
    {"name": "python", "status": "ok", "detail": "3.12.x (requires 3.12+)"},
    {
      "name": "external tools",
      "status": "info",
      "detail": "0/7 optional tools found; missing: subfinder, ...",
      "tools": [
        {
          "name": "nmap",
          "title": "Nmap",
          "binary": "nmap",
          "status": "missing",
          "path": null,
          "version": null,
          "min_version": "7.90",
          "capabilities": ["ports", "service", "tcp"],
          "detail": "nmap was not found on PATH"
        }
      ]
    }
  ]
}
```

The `external tools` check includes one structured row per adapter
(Subfinder, Amass, HTTPX, Nmap, Naabu, FFUF, Nuclei). Tool statuses are
`available`, `missing`, `unsupported`, or `error`. Text output renders a
separate capability table with tool, status, version, required minimum, path,
and capabilities. When `--no-tools` is used, neither the summary check nor the
table is present.

Statuses are `ok`, `info`, `warn`, and `fail`.

## `reconforge config`

### `config show`

Prints the fully merged configuration with sensitive values redacted.

```bash
reconforge config show                  # YAML
reconforge config show --format json
reconforge --json config show           # JSON, because --json is set
```

`--format` accepts `yaml` or `json`. When `--format` is omitted, YAML is used
unless the global `--json` flag is set, in which case JSON is used.

### `config validate`

Loads and validates the merged configuration, then reports its profile and the
sources that contributed to it.

```bash
reconforge config validate
reconforge --json config validate
```

Text output:

```text
configuration valid
profile: safe
sources: defaults, /home/user/.config/reconforge/config.yml, environment
```

### `config paths`

Prints the resolved configuration, data, cache, state, and log locations.

```bash
reconforge config paths
reconforge --json config paths
```

The JSON keys are `config_dir`, `config_file`, `data_dir`, `database`,
`cache_dir`, `state_dir`, and `log_dir`.

## `reconforge workspace`

Workspaces are durable homes for one engagement. Each workspace has a
human-readable `workspace.yml`, an authoritative `scope.yml`, and rows in the
local SQLite database. See [WORKSPACES.md](WORKSPACES.md) for the lifecycle and
on-disk layout.

```text
reconforge workspace create NAME --scope FILE [--slug SLUG]
                                 [--authorization-ref REF] [--use/--no-use]
reconforge workspace list
reconforge workspace show [SLUG]
reconforge workspace current
reconforge workspace use SLUG
reconforge workspace update SLUG --scope FILE [--authorization-ref REF]
reconforge workspace remove SLUG [--keep-files]
reconforge workspace cleanup [SLUG] [--older-than-days N] [--confirm] [--vacuum]
```

- `create` validates the scope file, writes `workspace.yml` and `scope.yml` with
  owner-only permissions, inserts the database record, records an audit event,
  and selects the workspace unless `--no-use` is given.
- `list` shows known workspaces and marks the current one with `*`.
- `show` resolves the current workspace when no slug is given. If `scope.yml`
  was edited by hand, `show` refuses to continue until the change is accepted
  with `workspace update`.
- `current` fails with `workspace.not_found` when nothing is selected.
- `use` changes the current pointer; it does not change the scope.
- `update` is the only supported way to replace a scope. The change is audited
  with the new digest and authorization reference.
- `remove` deletes the database record and, by default, the workspace files.
  `--keep-files` keeps the files for archival.
- `cleanup` previews retention cleanup by default and deletes only when
  `--confirm` is passed. `--older-than-days` accepts `1`–`3650` and falls back to
  `storage.retention_days` when omitted; if neither is set the command fails with
  `input.invalid`. Confirmed cleanup deletes terminal scans older than the
  cutoff, assets and findings whose `last_seen` is older than the cutoff, report
  records older than the cutoff, and expired provider cache entries. Report files
  are removed only when their recorded path resolves inside
  `<workspace>/reports/`; paths outside that directory are reported as skipped.
  Audit records are never deleted, and `VACUUM` runs only with `--vacuum` after a
  confirmed cleanup. Both previews and applies are audited as
  `workspace.cleanup`.

All workspace commands support the global `--json` flag. Successful JSON output
uses `{"ok": true, ...}`; errors use the same shape as other commands.

```bash
reconforge workspace create "Acme Lab" --scope acme-scope.yml --authorization-ref TICKET-42
reconforge --json workspace list
reconforge workspace show acme-lab
reconforge --workspace acme-lab config validate
```

`--workspace SLUG` takes precedence over the current pointer for one invocation.
If the slug does not exist, the command fails instead of silently falling back.

## `reconforge scan`

Runs a profile inside the selected workspace and persists the results. Passive
modules are described in [PASSIVE.md](PASSIVE.md); OSINT modules are described
in [OSINT.md](OSINT.md); subdomain modules are described in
[SUBDOMAINS.md](SUBDOMAINS.md); active modules are described in
[ACTIVE.md](ACTIVE.md); fuzzing and content discovery are described in
[FUZZ.md](FUZZ.md).

```text
reconforge scan TARGET [--profile NAME|PATH] [--module SLUG]... [--authorized]
reconforge scan TARGET [--allow-plugin NAME]...
reconforge scan --resume SCAN_ID [--authorized] [--allow-plugin NAME]...
```

| Option | Meaning |
| --- | --- |
| `TARGET` | Domain or host to scan. Omit only when resuming. |
| `--profile`, `-p` | Built-in profile name or a YAML profile path. Defaults to the configured profile (`safe` by default). A relative path resolves against the configuration directory (`reconforge config paths`); use an absolute path for a file elsewhere. |
| `--module`, `-m` | Run only this module slug. Repeat for several modules. |
| `--authorized` | Confirm written authorization for modules that require it. |
| `--resume` | Resume an interrupted scan by id instead of starting a new one. |
| `--allow-plugin` | Trust an installed `reconforge.modules` entry point or package for this run. Repeat for several plugins. |

Plugins are disabled unless `plugins.enabled` is true with a matching digest
allowlist entry or `--allow-plugin` names them for this run. Trust decisions are
recorded as `plugin.loaded` and `plugin.refused` workspace audit events. A
requested plugin that cannot be found or validated fails with `plugin.error`
after the audit event is written; an unrequested refused plugin leaves native
modules running. See [PLUGINS.md](PLUGINS.md).

`--module` narrows the profile to the named modules and recomputes
`requires_authorization` from them. The target is still checked against the
workspace scope before any module runs, and discovered assets are marked in or
out of scope.

Text output prints the scan id, status, totals, and a per-module table. JSON
output has this shape:

```json
{
  "ok": true,
  "scan": {
    "scan_id": "scan_...",
    "status": "completed",
    "modules": [
      {"module": "passive.dns", "status": "ok", "assets": 3, "findings": 2}
    ],
    "assets": 3,
    "findings": 2,
    "started_at": "2026-01-01T00:00:00+00:00",
    "finished_at": "2026-01-01T00:00:01+00:00",
    "error": null
  }
}
```

Resuming requires the same workspace and the same scope digest as the original
scan; otherwise the command fails with `scan.invalid_state` rather than mixing
results from different scopes.

Examples:

```bash
reconforge scan example.com
reconforge scan example.com --module passive.dns
reconforge scan example.com --module passive.ct --module passive.wayback
reconforge scan example.com --module osint.github
reconforge --json scan example.com --module passive.rdap
reconforge scan example.com --module subdomain.passive
reconforge scan example.com --module subdomain.bruteforce
reconforge scan example.com -m subdomain.passive -m subdomain.merge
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
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.screenshots --authorized
reconforge scan example.com -m fuzz.discovery --authorized
reconforge scan example.com -m fuzz.backups --authorized
reconforge scan example.com -m fuzz.params --authorized
reconforge scan example.com -m fuzz.api --authorized
reconforge scan example.com -m fuzz.vhosts --authorized
reconforge scan example.com -m fuzz.graphql --authorized
reconforge scan example.com -m fuzz.js --authorized
reconforge scan example.com -m fuzz.recursive --authorized
reconforge scan example.com --profile standard --authorized
reconforge scan example.com --module example.my_module --allow-plugin my-package
reconforge scan --resume scan_abc123
```

`safe` (the default profile) runs passive modules, `osint.github`,
`subdomain.passive`, and the network-free `subdomain.merge` pass but does not run
DNS brute force. Select `standard`/`deep` or pass `--module subdomain.bruteforce`
to opt in to brute force. `subdomain.alive`, `active.ports`, `active.services`,
`active.http`, `active.tls`, `active.headers`, `active.tech`, `active.methods`,
`active.crawl`, `active.screenshots`, `fuzz.discovery`, `fuzz.backups`,
`fuzz.params`, `fuzz.api`, `fuzz.vhosts`, `fuzz.graphql`, `fuzz.js`, and
`fuzz.recursive` are active modules, so selecting any of them requires
`--authorized`; `subdomain.merge`, `osint.github`, and `vuln.cve` need no
authorization because they perform no target requests. `osint.github` sends one
cached public repository search to GitHub and never downloads repository content.
`vuln.cve` reads explicit `cve_ids`/`cpes` from a profile or correlates the
versioned `technology` assets emitted by `active.tech` through the NVD API; it
never contacts the target or executes an exploit. Selecting `active.tech` and
`vuln.cve` together still requires `--authorized` because `active.tech` sends
requests to the target.
`active.ports` scans the target and earlier in-scope host assets for open TCP
ports. `active.services`
declares `active.ports` as a dependency, consumes its `service` assets, and
identifies them through a port map, one HTTP `HEAD`, and a TLS handshake; when no
port-scan assets are available it runs its own bounded connect scan. `active.http` declares `active.services` as
a dependency, consumes the web services it identified, and sends one
scope-checked `GET` to record status, title, redirects, response headers, and a
response hash. `active.tls` also depends on `active.services`, re-inspects TLS
endpoints, and records protocol, cipher, certificate, chain fingerprints, expiry
state, and issue findings. `active.headers` depends on `active.http` and analyses
the curated headers it stored without sending another request. `active.tech` also
depends on `active.http`, re-fetches each collected URL once through the
scope-checked client, and fingerprints servers, frameworks, CMS platforms, and
libraries; setting `fetch_html: false` restricts it to the stored headers.
`active.methods` also depends on `active.http`, sends only methods the scope file
allows (`OPTIONS` by default), parses `Allow` headers, and reports advertised
state-changing methods without sending them. `active.crawl` also depends on
`active.http`, follows same-scope links within depth and page limits, honours
`robots.txt`, and seeds from sitemaps. `active.screenshots` also depends on
`active.http`, captures in-scope URLs with an optional Playwright browser, and
emits PNG `document` assets; set `browser.enabled: true` (or
`RECONFORGE_BROWSER_ENABLED=1`) and install `.[browser]` plus
`playwright install chromium` to enable it. See [ACTIVE.md](ACTIVE.md) for bounds
and scope behaviour. `fuzz.discovery` seeds from in-scope URL assets (or the
target root), requests a bounded wordlist of relative paths with `GET`, and
filters catch-all pages using random baseline responses; it refuses to run when
the scope file does not allow `GET`. `fuzz.backups` derives bounded sibling
backup names from in-scope URL assets, adds a bundled backup list under the
origin and each source directory, and applies the same baseline filtering and
content classification. `fuzz.params` probes bounded parameter names on in-scope
endpoints with a fixed sentinel, requires a stable baseline, and compares each
response against both the baseline and a random control parameter. `fuzz.api`
probes bounded Swagger/OpenAPI document paths with the same calibration, parses
documents that declare a schema version and `paths`, and records declared
endpoints as `endpoint` assets without requesting them. `fuzz.vhosts` varies the
`Host` header against an address the target actually resolves to, pins every
connection to a validated literal while keeping the target URL authoritative for
scope and TLS SNI, and reports only routes that differ from a stable target
baseline and a random control Host. `fuzz.graphql` probes bounded GraphQL
endpoint paths with one read-only `__typename` query, requires `POST` in the
scope file, filters a random-path baseline, and can opt in to one safe schema
introspection request per detected endpoint. `fuzz.js` collects scripts from
bounded in-scope pages and script assets, extracts quoted absolute and
root-relative endpoint references with static regular expressions, and never
executes JavaScript. `fuzz.recursive` repeats the bounded path wordlist one
directory level at a time, accepting only directory-like hits as new seeds and
stopping at the configured depth, directory, and candidate caps. See
[FUZZ.md](FUZZ.md) for bounds, wordlist format, and soft-404 behaviour.

## `reconforge report`

Generates redacted, versioned workspace reports and deterministic scan
comparisons from data already stored in SQLite. Reporting only reads scan state;
it never runs modules or mutates scans, assets, or findings.

### `report generate`

```text
reconforge report generate [SLUG]
                           [--format json|markdown|md|html|csv]
                           [--output PATH|-]
                           [--scan SCAN_ID]
                           [--max-assets N] [--max-findings N]
                           [--force]
```

- `SLUG` defaults to the selected workspace.
- `--format`, `-f` defaults to `json` when global `--json` is set, otherwise
  `markdown`; `md` is an alias for `markdown`.
- `--scan` headlines the report with a specific scan in the workspace and fails
  with `scan.not_found` if it does not exist there. When omitted, the latest
  scan is used. Asset and finding sections cover the current workspace inventory,
  not just the headline scan's observations.
- `--max-assets` (default `10000`) and `--max-findings` (default `5000`) cap the
  included rows. Totals and truncation flags remain accurate, and the report
  records a limitation when a listing was capped. Findings are ordered by
  severity (`critical` to `info`), title, and id.
- Without `--output`, a file named
  `report-<scan-id-or-slug>-<YYYYMMDDTHHMMSSZ>.<ext>` is written under
  `<workspace>/reports/`. Explicit output paths are resolved by the operator and
  written atomically as UTF-8 with mode `0600` on POSIX systems. An existing file
  is refused with `report.error` unless `--force` is passed.
- `--output -` streams the rendered report to stdout without writing a file or
  recording a `reports` row. Streamed output is the raw report, not the CLI JSON
  envelope.
- File output records a row in the workspace `reports` table and writes a
  `report.generated` audit event. JSON mode prints
  `{"ok": true, "report": {...}, "scan_id": ..., "truncated": {...}}` for file
  output.

The report document has `kind: "reconforge.report"` and `schema_version: 1`, and
includes workspace and authorization metadata, the scope digest and rules, the
headline scan and module runs, methodology, summary counts, capped asset and
finding listings, limitations, tool versions, and an appendix describing
redaction and caps. Dynamic strings, mapping values, and sensitive URL query
parameters pass through the redaction pass before rendering; control characters
are stripped and long strings are bounded.

HTML reports are self-contained, autoescaped, include a restrictive Content
Security Policy meta tag (`default-src 'none'` with inline styles only), and
load no remote assets. Markdown escapes table-breaking characters and embeds no
raw HTML. CSV export writes one row per asset and finding and prefixes
formula-leading cells (`=`, `+`, `-`, `@`, tab, CR, LF, and leading whitespace
variants) with `'`.

### `report compare`

```text
reconforge report compare [SLUG] --baseline SCAN_ID --current SCAN_ID
                          [--format json|markdown|md]
                          [--output PATH|-] [--force]
```

- `--baseline` and `--current` are required scan ids in the workspace, with the
  baseline started before the current scan. Comparing a scan with itself, a
  reversed pair, or a scan from another workspace fails with `input.invalid`.
- `--format` accepts `json` or `markdown` (`md` alias) and defaults to `json`
  when global `--json` is set, otherwise `markdown`.
- Omitting `--output` or passing `-` streams the rendered comparison to stdout
  and records only the `report.compared` audit event. Writing to a file is
  atomic with mode `0600`, requires `--force` to overwrite, records a `reports`
  row with format `comparison-json` or `comparison-markdown`, and with `--json`
  prints `{"ok": true, "report": {...}, "summary": {...}}`.

Comparison output has `kind: "reconforge.comparison"`, `schema_version: 1`, and
no `generated_at` field, so identical inputs produce identical JSON and
Markdown; the output is redacted. Asset deltas are exact per-scan observations
from `asset_sources` and classify each workspace asset as `new`, `resolved`, or
`persistent`. Findings do not have per-scan snapshots; finding deltas are a
documented heuristic based on `first_seen`/`last_seen` interval overlap with each
scan's time window. Comparison output is capped and reports truncation flags and
limitations when limits apply.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Unexpected operational failure, a failing `doctor` check, or a failed scan. |
| `2` | Usage or configuration error. |
| `3` | Scope denied or authorization missing. |
| `4` | Partial scan results. |
| `130` | Interrupted or cancelled scan. |

`config` validation errors and invalid CLI usage exit with `2`; `doctor` exits
with `1` when a check fails; `scan` maps its final status to `0`, `4`, `1`, or
`130`. `report` format/input validation errors exit with `2`, a missing scan
exits with `1`, and an existing report file without `--force` exits with `1` and
code `report.error`. `workspace cleanup` validation errors exit with `2`.

## Status

Implemented now: `version`, `doctor`, `config show|validate|paths`,
`workspace create|list|show|current|use|update|remove|cleanup`,
`report generate|compare`, and `scan` with forty-one built-in modules: eleven
passive modules, four subdomain modules, nine active modules, eight `fuzz`
modules, six OSINT modules, and three vulnerability-intelligence modules.

Not implemented yet: standalone subcommand groups (`passive`, `active`,
`subdomains`, `osint`, `fuzz`), standalone subdomain permutation/validation
modules and shard resumption, well-known-path technology probes, authenticated
sessions, full-page/video capture, broader cross-source exposure correlation,
PDF reporting, `workspace export`, and POSIX signal wiring. The help output
intentionally describes only the available surface.
