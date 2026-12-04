"""Cancellation, execution context, and module registry contract."""

from __future__ import annotations

import logging
from dataclasses import dataclass

import pytest

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import PluginError, ScanCancelled, ValidationError
from reconforge.core.registry import ModuleRegistry, default_registry
from reconforge.models.enums import ModuleCategory
from reconforge.modules.base import BaseModule


def test_cancellation_is_sticky_and_reports_its_reason() -> None:
    token = CancellationToken()
    assert token.cancelled is False
    assert token.reason == "cancelled by operator"
    token.raise_if_cancelled()

    token.cancel("operator pressed Ctrl+C")
    assert token.cancelled is True
    assert token.reason == "operator pressed Ctrl+C"
    token.cancel("ignored")
    assert token.reason == "operator pressed Ctrl+C"

    with pytest.raises(ScanCancelled, match="Ctrl\\+C"):
        token.raise_if_cancelled()


async def test_cancellation_wait_raises() -> None:
    token = CancellationToken("stop now")
    token.cancel()
    with pytest.raises(ScanCancelled, match="stop now"):
        await token.wait()


def test_execution_context_exposes_offline_and_cancellation() -> None:
    token = CancellationToken()
    context = ExecutionContext(
        config=AppConfig.from_mapping({"offline": True}),
        scope=None,  # type: ignore[arg-type]
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=token,
        logger=logging.getLogger("reconforge.test"),
        workspace="default",
        scan_id="scan-1",
    )
    assert context.offline is True
    assert context.workspace == "default"
    assert context.scan_id == "scan-1"
    context.check_cancelled()

    token.cancel("stop")
    with pytest.raises(ScanCancelled):
        context.check_cancelled()


@dataclass(slots=True)
class DummyConfig:
    value: int = 1


class DummyModule(BaseModule[DummyConfig]):
    name = "Dummy module"
    slug = "test.dummy"
    description = "A module used to verify the contract."
    category = ModuleCategory.PASSIVE
    config_type = DummyConfig
    requires_authorization = False
    dependencies = ("dnspython",)

    async def run(self, ctx: ExecutionContext, config: DummyConfig) -> object:
        del ctx, config
        raise NotImplementedError


def test_valid_module_passes_the_contract() -> None:
    assert DummyModule.contract_errors() == ()


def test_registry_registers_and_queries_modules() -> None:
    registry = ModuleRegistry([DummyModule])
    assert len(registry) == 1
    assert "test.dummy" in registry
    assert "missing" not in registry
    assert 1 not in registry
    assert registry.get("test.dummy") is DummyModule
    assert registry.all() == (DummyModule,)
    assert registry.by_category(ModuleCategory.PASSIVE) == (DummyModule,)
    assert registry.by_category(ModuleCategory.ACTIVE) == ()

    with pytest.raises(ValidationError, match="unknown module"):
        registry.get("missing")


def test_registry_rejects_duplicate_slugs() -> None:
    registry = ModuleRegistry([DummyModule])
    with pytest.raises(PluginError, match="duplicate module slug"):
        registry.register(DummyModule)


def test_registry_rejects_contract_violations() -> None:
    class BadModule(DummyModule):
        name = ""
        slug = "Not Valid"
        category = "passive"  # type: ignore[assignment]

    with pytest.raises(ValidationError, match="invalid module") as caught:
        ModuleRegistry([BadModule])
    assert caught.value.detail is not None
    assert "name" in caught.value.detail
    assert "slug" in caught.value.detail
    assert "category" in caught.value.detail


def test_contract_requires_a_dataclass_config_and_string_dependencies() -> None:
    class BadConfigModule(DummyModule):
        config_type = dict  # type: ignore[assignment]

    problems = BadConfigModule.contract_errors()
    assert any("config_type" in problem for problem in problems)

    class BadDependenciesModule(DummyModule):
        dependencies = ["dnspython"]  # type: ignore[assignment]  # noqa: RUF012

    problems = BadDependenciesModule.contract_errors()
    assert any("dependencies" in problem for problem in problems)

    class NonBooleanFlagModule(DummyModule):
        critical = "yes"  # type: ignore[assignment]

    problems = NonBooleanFlagModule.contract_errors()
    assert any("critical" in problem for problem in problems)


def test_default_registry_contains_every_builtin_module() -> None:
    registry = default_registry()

    slugs = [module.slug for module in registry.all()]
    assert slugs == [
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
    ]
    for module in registry.all():
        assert module.contract_errors() == ()
        assert module.category in {
            ModuleCategory.PASSIVE,
            ModuleCategory.SUBDOMAIN,
            ModuleCategory.ACTIVE,
            ModuleCategory.FUZZ,
            ModuleCategory.OSINT,
            ModuleCategory.VULN,
        }
        expected_authorization = module.slug in {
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
            "subdomain.alive",
            "vuln.nuclei",
        }
        assert module.requires_authorization is expected_authorization
