"""Release 1.0 public API freeze and documentation consistency checks."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import typer

from reconforge.cli.main import app
from reconforge.config.defaults import ENV_OVERRIDES
from reconforge.config.schema import (
    AppConfig,
    BrowserConfig,
    HttpConfig,
    LoggingConfig,
    PluginsConfig,
    RateLimitConfig,
    StorageConfig,
    ToolsConfig,
)
from reconforge.core.errors import (
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_PARTIAL,
    EXIT_SCOPE_DENIED,
    EXIT_USAGE,
)
from reconforge.modules.builtins import BUILTIN_MODULES
from reconforge.plugins.manifest import (
    ALLOWED_PERMISSIONS,
    PLUGIN_API_VERSION,
    PLUGIN_ENTRY_POINT_GROUP,
)
from reconforge.reporting.comparison import COMPARISON_KIND, COMPARISON_SCHEMA_VERSION
from reconforge.reporting.document import REPORT_KIND, SCHEMA_VERSION

ROOT = Path(__file__).resolve().parent.parent

FROZEN_MODULE_SLUGS: tuple[str, ...] = (
    "active.crawl",
    "active.headers",
    "active.http",
    "active.methods",
    "active.ports",
    "active.screenshots",
    "active.services",
    "active.tech",
    "active.tls",
    "fuzz.api",
    "fuzz.backups",
    "fuzz.discovery",
    "fuzz.graphql",
    "fuzz.js",
    "fuzz.params",
    "fuzz.recursive",
    "fuzz.vhosts",
    "osint.buckets",
    "osint.cloud",
    "osint.company",
    "osint.documents",
    "osint.github",
    "osint.historical",
    "passive.asn",
    "passive.ct",
    "passive.dns",
    "passive.dnssec",
    "passive.emails",
    "passive.ipintel",
    "passive.mail",
    "passive.ptr",
    "passive.rdap",
    "passive.tech",
    "passive.wayback",
    "subdomain.alive",
    "subdomain.bruteforce",
    "subdomain.merge",
    "subdomain.passive",
    "vuln.config",
    "vuln.cve",
    "vuln.nuclei",
)

_CONFIG_SECTIONS: tuple[type[object], ...] = (
    HttpConfig,
    RateLimitConfig,
    StorageConfig,
    LoggingConfig,
    ToolsConfig,
    PluginsConfig,
    BrowserConfig,
)


def test_frozen_contract_constants() -> None:
    assert (EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_SCOPE_DENIED, EXIT_PARTIAL, EXIT_INTERRUPTED) == (
        0,
        1,
        2,
        3,
        4,
        130,
    )
    assert PLUGIN_API_VERSION == 1
    assert PLUGIN_ENTRY_POINT_GROUP == "reconforge.modules"
    expected_permissions = frozenset({"network", "filesystem", "subprocess"})
    assert expected_permissions == ALLOWED_PERMISSIONS
    assert (REPORT_KIND, SCHEMA_VERSION) == ("reconforge.report", 1)
    assert (COMPARISON_KIND, COMPARISON_SCHEMA_VERSION) == ("reconforge.comparison", 1)
    assert AppConfig().version == 1


def test_builtin_module_slugs_are_frozen() -> None:
    actual = tuple(sorted(module.slug for module in BUILTIN_MODULES))
    assert actual == FROZEN_MODULE_SLUGS
    assert len(actual) == 41


def _module_sections(text: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current: str | None = None
    buffer: list[str] = []
    for line in text.splitlines():
        if line.startswith("#### `") and line.endswith("`"):
            if current is not None:
                sections[current] = "\n".join(buffer)
            current = line.removeprefix("#### `").removesuffix("`")
            buffer = []
        elif current is not None:
            buffer.append(line)
    if current is not None:
        sections[current] = "\n".join(buffer)
    return sections


def test_modules_catalogue_matches_code() -> None:
    text = (ROOT / "docs" / "MODULES.md").read_text(encoding="utf-8")
    sections = _module_sections(text)
    assert set(sections) == set(FROZEN_MODULE_SLUGS)
    for module in BUILTIN_MODULES:
        section = sections[module.slug]
        assert f"**Name:** {module.name}" in section
        assert f"**Category:** `{module.category.value}`" in section
        expected_auth = "yes" if module.requires_authorization else "no"
        expected_net = "yes" if module.requires_network else "no"
        assert f"**Requires authorization:** {expected_auth}" in section
        assert f"**Requires network:** {expected_net}" in section
        for dependency in module.dependencies:
            assert f"`{dependency}`" in section.split("**Config defaults:**", 1)[0]
        for field in dataclasses.fields(module.config_type):
            assert f"`{field.name}=" in section, (module.slug, field.name)


def test_configuration_doc_covers_schema_and_environment() -> None:
    text = (ROOT / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8")
    for field in dataclasses.fields(AppConfig):
        assert f"`{field.name}`" in text, field.name
    for section in _CONFIG_SECTIONS:
        for field in dataclasses.fields(section):
            assert f"`{field.name}`" in text, (section.__name__, field.name)
    for variable in ENV_OVERRIDES:
        assert variable in text, variable


def test_cli_doc_covers_every_registered_command_and_option() -> None:
    text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
    command = typer.main.get_command(app)
    assert isinstance(command, typer.core.TyperGroup)
    for name, subcommand in command.commands.items():
        assert f"`{name}`" in text or f"`reconforge {name}`" in text, name
        if isinstance(subcommand, typer.core.TyperGroup):
            for nested_name, nested in subcommand.commands.items():
                documented = (
                    f"`{nested_name}`" in text
                    or f"### `{name} {nested_name}`" in text
                    or f"`{name} {nested_name}`" in text
                )
                assert documented, (name, nested_name)
                for param in nested.params:
                    for opt in param.opts:
                        if opt.startswith("--"):
                            assert opt in text, (name, nested_name, opt)
        else:
            for param in subcommand.params:
                for opt in param.opts:
                    if opt.startswith("--"):
                        assert opt in text, (name, opt)
    for global_option in ("--config", "--workspace", "--json", "--verbose", "--debug", "--offline"):
        assert global_option in text


def test_api_and_plugin_docs_cover_frozen_surface() -> None:
    api_text = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
    plugins_text = (ROOT / "docs" / "PLUGINS.md").read_text(encoding="utf-8")
    migration_text = (ROOT / "docs" / "MIGRATION.md").read_text(encoding="utf-8")
    for slug in FROZEN_MODULE_SLUGS:
        assert f"`{slug}`" not in api_text  # catalogue stays in MODULES.md
    for marker in (
        "PLUGIN_API_VERSION = 1",
        '"reconforge.report"',
        '"reconforge.comparison"',
        "schema_version: 1",
        "PRAGMA user_version = 2",
    ):
        assert marker in api_text, marker
    for token in (
        "PLUGIN_API_VERSION",
        "reconforge.modules",
        "min_reconforge",
        "permissions",
        "api_version",
        "filesystem",
        "subprocess",
    ):
        assert token in plugins_text or token in api_text, token
    for token in ("1.0.0", "version: 1", "schema_version: 1"):
        assert token in migration_text, token
