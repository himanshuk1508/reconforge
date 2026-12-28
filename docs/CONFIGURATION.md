# Configuration

ReconForge uses one strict YAML configuration file plus environment variables
and command-line overrides. Unknown keys are rejected: a silently ignored safety
setting is worse than a startup error. This document describes the behaviour
implemented in the current tree.

## Precedence

Highest wins:

1. Command-line overrides (currently `--offline`).
2. `RECONFORGE_*` environment variables.
3. Workspace configuration (`<data>/workspaces/<slug>/workspace.yml`, `config` block).
4. The selected YAML configuration file.
5. Built-in defaults.

`--config PATH` selects an explicit file. If it is provided (or
`RECONFORGE_CONFIG` is set) and the file does not exist, loading fails with a
configuration error. If no explicit file is selected and the default location
does not exist, defaults are used.

The workspace layer is read from the current workspace, or from the slug passed
with global `--workspace`. It is skipped when no workspace is selected. Workspace
configuration may change normal settings (profile, HTTP caps, logging) but must
not move `storage.data_dir` or the database file: those paths identify the
database that stores the workspace index itself. A violation exits with code `2`.

The resolved sources are reported by `reconforge config validate`; a workspace
layer appears as `workspace`.

## Default file location

Following the XDG base-directory convention:

```text
$XDG_CONFIG_HOME/reconforge/config.yml
~/.config/reconforge/config.yml
```

Override the file with `--config` or `RECONFORGE_CONFIG`. Override runtime
locations with `RECONFORGE_DATA_DIR`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and
`XDG_STATE_HOME`.

## Schema

Top-level keys:

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `version` | integer | `1` | Only version `1` is supported. |
| `profile` | string | `safe` | Lower-case letters, digits, `-`, `_`; starts with a letter. |
| `offline` | boolean | `false` | Disables network operations when supported. |
| `http` | mapping | see below | HTTP client policy. |
| `rate_limit` | mapping | see below | Global and per-host limits. |
| `storage` | mapping | see below | Database location, name, and retention preset. |
| `logging` | mapping | see below | Log level and format. |
| `tools` | mapping | see below | Optional external-tool policy. |
| `plugins` | mapping | see below | Plugin loading policy. |
| `browser` | mapping | see below | Optional headless browser screenshots. |
| `providers` | mapping | `{}` | Optional data-provider credentials. |

Booleans accept YAML booleans or the strings `true/false`, `1/0`, `yes/no`, and
`on/off`.

### `http`

| Key | Type | Default | Range |
| --- | --- | --- | --- |
| `timeout_s` | number | `10.0` | `0.1`–`300` |
| `max_response_bytes` | integer | `10485760` (10 MiB) | `1024`–`1073741824` |
| `max_redirects` | integer | `5` | `0`–`20` |
| `retries` | integer | `2` | `0`–`5` |
| `backoff_base_s` | number | `0.5` | `0`–`10` |
| `verify_tls` | boolean | `true` | — |
| `user_agent` | string or null | `null` | At most 256 characters. |

Redirects are followed manually by the scoped client so every hop is validated
against scope. HTTPS-to-HTTP downgrades are refused by default.

### `rate_limit`

| Key | Type | Default | Range |
| --- | --- | --- | --- |
| `global_rps` | number | `2.0` | `0.1`–`100` |
| `per_host_rps` | number | `1.0` | `0.1`–`100` |
| `burst` | integer | `2` | `1`–`100` |
| `max_concurrency` | integer | `8` | `1`–`64` |

Per-host buckets are keyed by registrable domain, not by full hostname, so
`a.example.com` and `b.example.com` share a budget. The same limiter is used by
the HTTP client and by DNS brute force/recursion, so subdomain enumeration cannot
exceed the configured request rate.

### `storage`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `data_dir` | string or null | `null` | Relative paths resolve from the working directory; XDG data directory is the fallback. |
| `db_name` | string | `reconforge.db` | Plain file name; must end in `.db`, `.sqlite`, or `.sqlite3`. |
| `retention_days` | integer or null | `null` | Optional cleanup default in days, `1`–`3650`. Used by `workspace cleanup` when `--older-than-days` is omitted; cleanup still previews unless `--confirm` is passed. |

### `logging`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `level` | string | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` (case-insensitive). |
| `json_logs` | boolean | `false` | One JSON object per line. |
| `log_file` | string or null | `null` | Optional path for a second log handler. |

Operational logs always go to stderr. Credential-shaped substrings and sensitive
extra keys are redacted before they are rendered.

### `tools`

| Key | Type | Default | Range |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | — |
| `timeout_s` | integer | `300` | `1`–`3600` |

`tools.enabled` is a global gate for external-tool modules. `vuln.nuclei` also
declares its own per-run `timeout_s` so a scan profile can tighten the wall-clock
limit without changing the global tool policy. The module still skips when
`tools.enabled` is `false`.

### `plugins`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Plugins are opt-in and disabled by default. |
| `allowlist` | list of strings | `[]` | Distribution digest allowlist used only when `enabled` is true. Entries use `<package>@sha256:<64 hex characters>` (also `<package>=sha256:<digest>` or `<package>:sha256:<digest>`). |

When plugins are enabled, each installed `reconforge.modules` entry point is
checked against the allowlist before import. A missing, malformed, or
mismatched digest is refused with an audit event; the current digest is included
in the refusal message so it can be reviewed and pinned deliberately. Passing
`scan --allow-plugin <name>` trusts that plugin for one run even when
`plugins.enabled` is false. Plugins are never installed or updated by
ReconForge. See [PLUGINS.md](PLUGINS.md).

### `browser`

Optional headless browser settings used only by `active.screenshots`. The
browser is disabled by default and requires the `browser` extra and a Chromium
binary (`pip install ".[browser]"` then `playwright install chromium`).
Configuration enables the feature; it does not install the browser.

| Key | Type | Default | Range |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | — |
| `timeout_s` | number | `8.0` | `0.1`–`120` |
| `width` | integer | `1280` | `1`–`4096` |
| `height` | integer | `720` | `1`–`4096` |

### `providers`

Optional third-party integrations. A provider entry never stores a credential;
it stores only the *name* of an environment variable:

```yaml
providers:
  crtsh:
    enabled: true
  github:
    token_env: GITHUB_TOKEN
  cloud:
    token_env: GITHUB_TOKEN
  nvd:
    token_env: NVD_API_KEY
  wikipedia:
    enabled: true
    timeout_s: 10
```

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | A missing entry is enabled with built-in defaults. |
| `token_env` | string or null | `null` | Upper-case environment variable name. |
| `timeout_s` | number | `10.0` | `0.1`–`300` |

Providers used by the current passive, subdomain, OSINT, and vulnerability
modules are `crtsh`, `wayback`, `rdap`, `ipwhois`, `github`, `cloud`,
`wikipedia`, and `nvd`. Only `github`, `cloud`, and `nvd` accept an optional
token; none requires a key. Disabling a provider makes its module return
`skipped` instead of attempting a request; both `passive.ct` and
`subdomain.passive` use `crtsh`, both `passive.wayback` and `subdomain.passive`
use `wayback`, `passive.rdap` uses `rdap`, `passive.ipintel` uses `ipwhois`,
`osint.github` uses `github`, `osint.cloud` uses `cloud`, `osint.company` uses
`wikipedia`, and `vuln.cve` uses `nvd`. Team Cymru ASN data is read over DNS, so
it has no provider entry. `osint.buckets` uses the allowlisted provider
transport directly when `verify_public` is enabled.

The `nvd` provider caches responses for 24 hours and paces real requests at
roughly one every six seconds anonymously, or one every 0.6 seconds when
`NVD_API_KEY` is present. Cache hits are never delayed. The key is sent in the
`apiKey` request header, never in the URL, cache key, logs, database, or reports.

At runtime `SecretStore` resolves the value from the environment. It is never
written to configuration output, logs, the database, or reports.

## Environment variables

Configuration overrides:

| Variable | Config path | Type |
| --- | --- | --- |
| `RECONFORGE_PROFILE` | `profile` | string |
| `RECONFORGE_OFFLINE` | `offline` | boolean |
| `RECONFORGE_HTTP_TIMEOUT_S` | `http.timeout_s` | number |
| `RECONFORGE_HTTP_MAX_RESPONSE_BYTES` | `http.max_response_bytes` | integer |
| `RECONFORGE_HTTP_MAX_REDIRECTS` | `http.max_redirects` | integer |
| `RECONFORGE_HTTP_RETRIES` | `http.retries` | integer |
| `RECONFORGE_HTTP_VERIFY_TLS` | `http.verify_tls` | boolean |
| `RECONFORGE_GLOBAL_RPS` | `rate_limit.global_rps` | number |
| `RECONFORGE_PER_HOST_RPS` | `rate_limit.per_host_rps` | number |
| `RECONFORGE_BURST` | `rate_limit.burst` | integer |
| `RECONFORGE_MAX_CONCURRENCY` | `rate_limit.max_concurrency` | integer |
| `RECONFORGE_DB_NAME` | `storage.db_name` | string |
| `RECONFORGE_STORAGE_RETENTION_DAYS` | `storage.retention_days` | integer |
| `RECONFORGE_LOG_LEVEL` | `logging.level` | string |
| `RECONFORGE_JSON_LOGS` | `logging.json_logs` | boolean |
| `RECONFORGE_TOOLS_ENABLED` | `tools.enabled` | boolean |
| `RECONFORGE_PLUGINS_ENABLED` | `plugins.enabled` | boolean |
| `RECONFORGE_BROWSER_ENABLED` | `browser.enabled` | boolean |
| `RECONFORGE_BROWSER_TIMEOUT_S` | `browser.timeout_s` | number |
| `RECONFORGE_BROWSER_WIDTH` | `browser.width` | integer |
| `RECONFORGE_BROWSER_HEIGHT` | `browser.height` | integer |

Location variables:

| Variable | Effect |
| --- | --- |
| `RECONFORGE_CONFIG` | Explicit configuration file path. |
| `RECONFORGE_DATA_DIR` | Data directory (contains the database). |
| `XDG_CONFIG_HOME` | Base for the configuration directory. |
| `XDG_DATA_HOME` | Base for the data directory. |
| `XDG_CACHE_HOME` | Base for the cache directory. |
| `XDG_STATE_HOME` | Base for state and logs. |

Empty values are ignored. Unrecognised `RECONFORGE_*` names are not silently
mapped onto configuration keys.

## Example

```yaml
version: 1
profile: safe
offline: false

http:
  timeout_s: 10
  max_response_bytes: 10485760
  max_redirects: 5
  retries: 2
  backoff_base_s: 0.5
  verify_tls: true
  user_agent: null

rate_limit:
  global_rps: 2
  per_host_rps: 1
  burst: 2
  max_concurrency: 8

storage:
  data_dir: null
  db_name: reconforge.db
  retention_days: null

logging:
  level: INFO
  json_logs: false
  log_file: null

tools:
  enabled: true
  timeout_s: 300

plugins:
  enabled: false
  allowlist: []

browser:
  enabled: false
  timeout_s: 8.0
  width: 1280
  height: 720

providers: {}
```

## Workspace configuration

Each workspace directory contains a `workspace.yml` document:

```yaml
version: 1
name: Acme Lab
slug: acme-lab
created_at: "2026-11-06T10:00:00.000000Z"
updated_at: "2026-11-06T10:00:00.000000Z"
authorization_ref: TICKET-42
config:
  profile: safe
  http:
    timeout_s: 5
```

Only the `config` block participates in configuration precedence. The metadata
fields are managed by ReconForge. `workspace.yml` must declare version `1`; a
newer version is rejected rather than partially understood.

The workspace scope is **not** part of this file. It lives in `scope.yml` next to
it and is parsed by the scope engine, so a generic configuration key can never
broaden scope. See [WORKSPACES.md](WORKSPACES.md).

## Scope policy file

The scope engine validates a separate YAML document through
`reconforge.scope.models.load_scope_file`. Workspace `create` and `update` use it,
and `scan` loads the workspace's stored scope before any module runs.

```yaml
version: 1

authorization:
  confirmed: true
  reference: "TICKET-123"

allow:
  domains:
    - example.com
    - domain: lab.example
      include_subdomains: false
  ips:
    - 192.0.2.0/24
  ports: [443]
  schemes: [https]
  methods: [GET, HEAD]

deny:
  domains: [secret.example.com]
  ips: [192.0.2.128/25]

limits:
  global_rps: 2
  per_host_rps: 1
  max_concurrency: 8
  request_timeout_s: 10
  max_redirects: 5
  allow_private_addresses: false
```

Rules enforced by the parser and matcher:

- At least one allowed domain or network block is required.
- Public suffixes such as `com` and `co.uk` are rejected as too broad.
- Wildcards are only accepted as a leading `*.`; they enable subdomain matching.
- Deny rules always win over allow rules.
- Reserved, private, and link-local addresses are denied unless
  `allow_private_addresses` is true **and** the address is inside an explicitly
  allowed CIDR.
- Cloud metadata endpoints (`169.254.169.254` and `fd00:ec2::254`) are always
  denied, including in lab mode.
- When address scope is configured, every DNS answer must match; otherwise the
  request fails closed.
- `allow.ports` is optional. When present, it restricts both HTTP URLs and raw
  TCP connection attempts; ports outside the list are rejected before connect.
- Both the scope file and the operator must confirm authorization before active
  work is allowed.

## Validation and errors

`reconforge config validate` performs a full load and validation. Invalid YAML,
unknown keys, out-of-range values, and malformed provider names exit with code
`2` and an actionable message. Use `--json` for a machine-readable error object:

```json
{
  "ok": false,
  "error": {
    "code": "config.invalid",
    "message": "unknown configuration key(s) at config.http: unknown_key",
    "detail": null
  }
}
```
