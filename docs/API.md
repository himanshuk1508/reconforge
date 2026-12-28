# Public API and Compatibility Contract

ReconForge **1.0.0** freezes the interfaces listed in this document for the 1.x
release line. Additive changes are allowed in minor releases; removing,
renaming, or changing the meaning of a frozen interface requires a major
version and a deprecation release first.

Internal modules and helpers that are not listed here may change between minor
releases without notice. Anything exported from a package that defines
`__all__` should be treated as supported unless this document classifies it as
internal.

## Versioning

- Releases follow semantic versioning: `MAJOR.MINOR.PATCH`.
- `reconforge.__version__` is the single runtime version used by the CLI,
  user-agent string, report metadata, and plugin compatibility checks.
- A plugin manifest's `min_reconforge` is compared against
  `reconforge.__version__`; a plugin that requires a newer core is refused.
- Pre-1.0 development snapshots were not stable releases. See
  [MIGRATION.md](MIGRATION.md) for the 1.0.0 notes.

## Frozen in 1.0

| Area | Contract | Version marker |
| --- | --- | --- |
| CLI surface | Commands, options, exit codes, and JSON envelope described in [CLI.md](CLI.md) | 1.0 |
| Configuration document | `version: 1`, strict unknown-key rejection, precedence order in [CONFIGURATION.md](CONFIGURATION.md) | `1` |
| Scope document | `version: 1`, allow/deny semantics in [CONFIGURATION.md](CONFIGURATION.md) and [SECURITY.md](SECURITY.md) | `1` |
| Workspace document | `workspace.yml` `version: 1`; scope changes only through `workspace update` | `1` |
| Plugin API | Entry-point group `reconforge.modules`, manifest fields, permissions, `BaseModule` contract | `PLUGIN_API_VERSION = 1` |
| Report document | `kind: "reconforge.report"` with `schema_version: 1` | `SCHEMA_VERSION = 1` |
| Comparison document | `kind: "reconforge.comparison"` with `schema_version: 1` | `COMPARISON_SCHEMA_VERSION = 1` |
| Built-in module catalogue | The 41 built-in slugs in [MODULES.md](MODULES.md) | 1.0 |
| Storage schema | Forward-only SQLite migrations; schema version 2 at 1.0.0 | `PRAGMA user_version = 2` |
| Error and exit codes | `0`, `1`, `2`, `3`, `4`, `130`, and documented error `code` strings | 1.0 |

### CLI

The following commands and subcommands are frozen in 1.0:

```text
reconforge version
reconforge doctor [--tools/--no-tools] [--network]
reconforge config show|validate|paths
reconforge workspace create|list|show|current|use|update|remove|cleanup
reconforge scan [TARGET] [--profile] [--module] [--authorized] [--resume] [--allow-plugin]
reconforge report generate|compare
```

Global options must precede the subcommand: `--config/-c`, `--workspace/-w`,
`--json`, `--verbose/-v`, `--debug`, `--offline`. Machine-readable stdout is
only produced when `--json` is set, except `report --output -` which streams the
rendered report verbatim. New optional flags and new subcommands may be added in
minor releases. Removing or renaming an existing flag, or changing the default
of a safety-relevant flag such as `--authorized`, requires a major release.

### JSON envelopes

Successful commands emit an object with `"ok": true` and a command-specific
payload. Errors emit `{"ok": false, "error": {"code", "message", "detail"}}` on
stderr. Existing keys keep their names and types across 1.x; new keys may be
added. Report and comparison payloads are versioned documents with `kind` and
`schema_version`.

### Configuration, scope, and workspace documents

- Unknown keys remain hard errors. A new optional key added in a minor release
  has a default that preserves existing behaviour.
- Scope rules remain fail-closed: deny rules win, private and metadata
  addresses stay denied unless explicitly allowed in lab mode, and every
  resolved address is checked before connecting.
- Existing workspace directories remain readable; the `workspace.yml` metadata
  and `scope.yml` digest rules do not change within version 1.

### Plugin API version 1

Plugins are ordinary Python distributions installed separately and disabled by
default. The frozen plugin contract is:

- Entry-point group: `reconforge.modules`.
- Manifest fields: `api_version` (must equal `PLUGIN_API_VERSION = 1`),
  `module_class`, `min_reconforge`, `permissions`, `author`, and optional
  `name`/`description`.
- Allowed permission names: `network`, `filesystem`, `subprocess`.
- Module class requirements: subclass of `reconforge.modules.base.BaseModule`,
  valid `phase.technique` slug, `ModuleCategory` value, dataclass `config_type`,
  tuple-of-strings `dependencies`, boolean flags, and
  `async def run(ctx, config) -> ModuleResult`.
- Trust requires a distribution digest allowlist entry when
  `plugins.enabled: true`, or a one-run `--allow-plugin` flag. Trust decisions
  are audited. Plugins run in-process and are not sandboxed.

The Python names a plugin may rely on are:

```python
from reconforge.core.context import ExecutionContext, ResultSink
from reconforge.core.errors import ReconForgeError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import (
    AssetKind,
    Confidence,
    ModuleCategory,
    ModuleStatus,
    Severity,
)
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
```

`reconforge.models.results.ModuleResult` and the asset/finding models are the
module boundary; direct SQLite access and reliance on private `_` attributes are
unsupported. See [PLUGINS.md](PLUGINS.md) for the complete manifest and trust
flow.

### Built-in modules

The 41 built-in module slugs in [MODULES.md](MODULES.md) are frozen for 1.x.
Built-in module configuration keys and defaults are documented in
[MODULES.md](MODULES.md) and the per-area guides; options may be added with
backwards-compatible defaults. Removing a built-in slug or changing its
category or dependency contract requires a major release.

### Reporting schemas

- Report documents carry `"kind": "reconforge.report"` and
  `"schema_version": 1`. JSON is the canonical form; Markdown, HTML, and CSV
  are views of the same redacted document.
- Comparisons carry `"kind": "reconforge.comparison"` and
  `"schema_version": 1`. Comparison documents are deterministic and omit
  `generated_at`.
- Renderers may add fields in a minor release. Renaming or removing a field,
  or changing redaction guarantees, requires a schema version bump and an entry
  in [MIGRATION.md](MIGRATION.md).

### Storage

The SQLite schema is an implementation detail, but data compatibility is not:
migrations are forward-only, applied automatically on open, and never delete
workspace, asset, finding, report, or audit rows without explicit operator
cleanup. Version 1.0.0 ships migrations `0001_init.sql` and
`0002_reporting.sql` (schema version 2). Downgrading a database to an older
ReconForge release is unsupported; restore a backup instead.

### Error codes

Exit codes are part of the CLI contract:

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Operational failure, failed `doctor` check, or failed scan |
| `2` | Usage or configuration error |
| `3` | Scope denied or authorization missing |
| `4` | Partial scan results |
| `130` | Interrupted or cancelled scan |

Documented error `code` values such as `config.invalid`, `input.invalid`,
`scope.denied`, `scope.authorization_required`, `plugin.error`,
`report.error`, and `scan.invalid_state` are stable; new codes may be added.

## Deprecation policy

Deprecated CLI flags, configuration keys, plugin manifest fields, or document
fields remain functional for at least one minor release, emit a visible warning
or documentation note, and are removed only in the next major release. Breaking
changes are recorded in [CHANGELOG.md](../CHANGELOG.md) and
[MIGRATION.md](MIGRATION.md).

## Internal interfaces

The following are not frozen and may change without a major version bump:
scheduler and engine internals, database helper classes, provider transport
details, adapter command lines, template internals, logging formats, and any
module, class, or function whose name begins with `_`. Optional external-tool
adapters and their parsers are stable enough for `doctor --tools`, but their
invocation details may track upstream tool changes.
