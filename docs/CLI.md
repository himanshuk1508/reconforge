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
recursive directory discovery, public GitHub repository intelligence, and NVD CVE
lookup with versioned technology correlation are available; the remaining OSINT,
reporting, and `workspace export` remain planned.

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
    {"name": "python", "status": "ok", "detail": "3.12.x (requires 3.12+)"}
  ]
}
```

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
                                 [--authorization-ref REF] [--no-use]
reconforge workspace list
reconforge workspace show [SLUG]
reconforge workspace current
reconforge workspace use SLUG
reconforge workspace update SLUG --scope FILE [--authorization-ref REF]
reconforge workspace remove SLUG [--keep-files]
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
reconforge scan --resume SCAN_ID [--authorized]
```

| Option | Meaning |
| --- | --- |
| `TARGET` | Domain or host to scan. Omit only when resuming. |
| `--profile`, `-p` | Built-in profile name or a YAML profile path. Defaults to the configured profile (`safe` by default). |
| `--module`, `-m` | Run only this module slug. Repeat for several modules. |
| `--authorized` | Confirm written authorization for modules that require it. |
| `--resume` | Resume an interrupted scan by id instead of starting a new one. |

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
`130`.

## Status

Implemented now: `version`, `doctor`, `config show|validate|paths`,
`workspace create|list|show|current|use|update|remove`, and `scan` with
thirty-three built-in modules: eleven Phase 3 passive modules, one Phase 7 OSINT
module, four subdomain modules, nine Phase 5 active modules, and the eight
Phase 6 `fuzz` modules.

Not implemented yet: standalone subdomain permutation/validation modules,
well-known-path technology probes, the remaining OSINT and
vulnerability-intelligence modules, `report`, and `workspace export`.
The help output intentionally describes only the available surface.
