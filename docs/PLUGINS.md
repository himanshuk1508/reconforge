# Plugins

ReconForge can load third-party modules from installed Python distributions.
Plugins are **disabled by default** and are never downloaded, installed, or
updated by ReconForge. In-process plugins run with the full privileges of your
user account; trust decisions are explicit and recorded in the workspace audit
log.

## Trust boundary

A plugin is ordinary Python code imported into the ReconForge process. It is
not sandboxed, resource-limited, or isolated in a subprocess. Only enable a
plugin whose source and installed distribution you have reviewed.

Loading a plugin requires one of:

1. `plugins.enabled: true` plus a digest allowlist entry in the user or
   workspace configuration, or
2. a one-run `--allow-plugin <name>` CLI flag passed to `reconforge scan`
   (repeat the flag for several plugins).

The explicit CLI flag works even while `plugins.enabled` is `false`; it does not
persist trust for future runs.

## Discovery

Plugins register an entry point in the `reconforge.modules` group, for example
in their own `pyproject.toml`:

```toml
[project.entry-points."reconforge.modules"]
my_module = "my_package.module:MyModule"
```

Entry-point metadata is inspected without importing the plugin. The installed
distribution digest is computed before trust is granted and before the entry
point is imported.

## Manifest

The loaded entry point must expose a manifest mapping through a class attribute
named `plugin_manifest`, `PLUGIN_MANIFEST`, or `manifest`, or through a module
attribute named `PLUGIN_MANIFEST`, `MANIFEST`, or `plugin_manifest` on its
defining module.

Required fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `api_version` | integer | Plugin API version. This build implements version `1`. |
| `module_class` | string | Dotted Python identifier of the `BaseModule` subclass (class name, qualified name, or module-qualified name). |
| `min_reconforge` | string | Minimum ReconForge core version, dotted numeric form such as `1.0.0`. |
| `permissions` | list of strings | Declared capabilities. Allowed values: `network`, `filesystem`, `subprocess`. |
| `author` | string | Non-empty author or maintainer name. |

Optional fields are `name` and `description`. Unknown permissions, a mismatched
API version, a newer required core version, or missing metadata cause refusal
with a clear reason.

A plugin module that declares `requires_network = True` must request the
`network` permission. The class must otherwise satisfy `BaseModule` contract
checks: a valid slug, description, category, dataclass config type, dependency
tuple of strings, and a `run(context, config)` method returning the standard
`ModuleResult` envelope. Duplicate slugs are refused.

## Digest allowlist

Configuration entries use the form:

```yaml
plugins:
  enabled: true
  allowlist:
    - my-package@sha256:<64 lowercase hex characters>
```

`<name>=sha256:<digest>` and `<name>:sha256:<digest>` are also accepted. The
name is matched case-insensitively against the entry-point name or installed
distribution name, with punctuation normalized.

The digest is a SHA-256 over the installed distribution's files in sorted
relative-path order. Each file contributes its POSIX-style relative path, a NUL
byte, its raw bytes, and a NUL byte. `.pyc` files and files beneath
`__pycache__` are excluded; missing files are skipped. The digest is intended
for detecting distribution changes between review and execution, not as a
signature or proof of publisher identity.

The currently installed digest is printed in a refusal message when a plugin is
not allowlisted, making it possible to review and pin it deliberately. A
configured allowlist entry only applies while `plugins.enabled` is `true`.
Malformed allowlist entries are refused when plugin loading is enabled.

## Refusal and audit behaviour

- Refused plugins are not imported. Refusal reasons include untrusted status,
  digest mismatch, invalid metadata, unsupported API version, contract
  violations, duplicate slugs, or import failure.
- A configured but refused plugin does not stop a scan using native modules.
- A plugin named by `--allow-plugin` that cannot be found, imported, or
  validated causes the scan to exit with `plugin.error` after the audit event
  is written.
- Every trust decision is written to the workspace audit log as
  `plugin.loaded` (decision `allow`) or `plugin.refused` (decision `deny`),
  including the plugin name, package, digest when available, reason, and
  metadata such as module slug and permissions.

## Example module

```python
from dataclasses import dataclass

from reconforge.core.time import utc_now
from reconforge.models.enums import ModuleCategory
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule


@dataclass(slots=True)
class MyConfig:
    limit: int = 10


class MyModule(BaseModule[MyConfig]):
    name = "My module"
    slug = "example.my_module"
    description = "Example offline plugin module."
    category = ModuleCategory.PASSIVE
    config_type = MyConfig
    requires_authorization = False
    requires_network = False
    dependencies = ()

    plugin_manifest = {
        "api_version": 1,
        "module_class": "MyModule",
        "min_reconforge": "1.0.0",
        "permissions": [],
        "author": "Your Name",
    }

    async def run(self, ctx, config: MyConfig) -> ModuleResult:
        started = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target=ctx.target or "",
            started_at=started,
            finished_at=started,
        )
```

Run the trusted plugin for one scan:

```bash
reconforge scan example.com --module example.my_module \
  --allow-plugin my-package
```

or enable persistent trust with its digest:

```bash
reconforge config show --format yaml   # inspect configuration first
# pin <package>@sha256:<digest> under plugins.allowlist and set plugins.enabled: true
reconforge scan example.com --module example.my_module
```

Plugins still go through normal scope, authorization, persistence, reporting,
and scheduling rules. A plugin cannot expand the authorized scope.
