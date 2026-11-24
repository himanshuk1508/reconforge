"""The ``osint.cloud`` module: public cloud intelligence without target traffic."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ProviderRateLimited
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus
from reconforge.modules.osint import cloud as cloud_module
from reconforge.modules.osint.cloud import CloudIntelConfig, CloudIntelModule
from reconforge.net.client import ScopedHttpClient
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.cloud import CloudRepository
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.runtime import ProviderRuntime
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


def _context(
    *,
    target: str = "example.com",
    providers: ProviderRuntime | None = None,
) -> ExecutionContext:
    guard, resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.osint.cloud"),
        target=target,
        providers=providers,
    )


def _providers(
    *,
    disabled: bool = False,
) -> ProviderRuntime:
    return ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings={"cloud": ProviderConfig(enabled=not disabled)},
        secrets=None,
    )


def _repo(**overrides: object) -> CloudRepository:
    values: dict[str, object] = {
        "full_name": "example-labs/example.com-portal",
        "url": "https://github.com/example-labs/example.com-portal",
        "owner_login": "example-labs",
        "owner_type": "Organization",
        "description": "Customer portal for example.com",
        "homepage": "https://portal.example-labs.test",
        "language": "TypeScript",
        "stars": 42,
        "forks": 3,
        "archived": False,
        "fork": False,
        "is_private": False,
    }
    values.update(overrides)
    return CloudRepository(**values)  # type: ignore[arg-type]


def _patch(
    monkeypatch: pytest.MonkeyPatch,
    repositories: tuple[CloudRepository, ...],
    *,
    error: BaseException | None = None,
) -> list[tuple[str, int]]:
    calls: list[tuple[str, int]] = []

    class Fake:
        def __init__(self, runtime: ProviderRuntime) -> None:
            self.runtime = runtime

        async def search_repositories(
            self,
            query: str,
            *,
            max_results: int = 25,
        ) -> tuple[CloudRepository, ...]:
            calls.append((query, max_results))
            if error is not None:
                raise error
            return repositories

    monkeypatch.setattr(cloud_module, "CloudProvider", Fake)
    return calls


async def test_cloud_module_reports_public_repositories(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repositories = (
        _repo(),
        _repo(
            full_name="analyst/example-recon-notes",
            url="https://github.com/analyst/example-recon-notes",
            owner_login="analyst",
            owner_type="User",
            description="Notes about example.com reconnaissance",
            homepage=None,
            language="Python",
            stars=7,
            forks=1,
        ),
    )
    calls = _patch(monkeypatch, repositories)

    result = await CloudIntelModule().run(_context(providers=_providers()), CloudIntelConfig())

    assert result.status is ModuleStatus.OK
    assert calls == [('"example.com" in:name,description', 25)]
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {
        "https://github.com/example-labs/example.com-portal",
        "https://github.com/analyst/example-recon-notes",
    }
    assert assets["https://github.com/example-labs/example.com-portal"].in_scope is False

    findings = {finding.asset_key: finding for finding in result.findings}
    portal = findings["https://github.com/example-labs/example.com-portal"]
    assert portal.type == "osint.cloud_repository"
    assert portal.confidence is Confidence.MEDIUM
    assert portal.evidence["owner_type"] == "Organization"
    assert "github.com/example-labs/example.com-portal" in portal.references[0]

    assert result.metrics["results"] == 2
    assert result.metrics["repositories"] == 2


async def test_cloud_module_skips_when_the_provider_is_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _patch(monkeypatch, (_repo(),))

    result = await CloudIntelModule().run(
        _context(providers=_providers(disabled=True)),
        CloudIntelConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert calls == []


async def test_cloud_module_filters_forks_archived_and_irrelevant_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repositories = (
        _repo(
            full_name="example-labs/example.com-fork",
            url="https://github.com/example-labs/example.com-fork",
            fork=True,
        ),
        _repo(
            full_name="example-labs/legacy-example.com",
            url="https://github.com/example-labs/legacy-example.com",
            archived=True,
        ),
        _repo(full_name="noise/unrelated", description="An unrelated project"),
        _repo(),
    )
    _patch(monkeypatch, repositories)

    result = await CloudIntelModule().run(
        _context(providers=_providers()),
        CloudIntelConfig(include_forks=False, include_archived=False),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets if asset.kind is AssetKind.URL] == [
        "https://github.com/example-labs/example.com-portal"
    ]
    assert result.metrics["filtered_forks"] == 1
    assert result.metrics["filtered_archived"] == 1
    assert result.metrics["filtered_irrelevant"] == 1


async def test_cloud_module_returns_partial_on_a_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch(monkeypatch, (), error=ProviderRateLimited("slow down"))

    result = await CloudIntelModule().run(_context(providers=_providers()), CloudIntelConfig())

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors[0].code == "provider.rate_limited"


async def test_cloud_module_fails_on_a_provider_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch(monkeypatch, (), error=ProviderError("broken"))

    result = await CloudIntelModule().run(_context(providers=_providers()), CloudIntelConfig())

    assert result.status is ModuleStatus.ERROR
    assert result.errors[0].code == "provider.error"
