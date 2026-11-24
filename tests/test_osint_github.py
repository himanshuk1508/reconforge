"""The ``osint.github`` module: public repository intelligence without target traffic."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.config.secrets import SecretStore
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ProviderRateLimited
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus
from reconforge.modules.osint import github as github_module
from reconforge.modules.osint.github import GitHubIntelConfig, GitHubIntelModule
from reconforge.net.client import ScopedHttpClient
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.github import GitHubRepository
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
        logger=logging.getLogger("test.osint.github"),
        target=target,
        providers=providers,
    )


def _providers(
    *,
    disabled: bool = False,
    secrets: SecretStore | None = None,
) -> ProviderRuntime:
    return ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings={"github": ProviderConfig(enabled=not disabled)},
        secrets=secrets,
    )


def _repo(**overrides: object) -> GitHubRepository:
    values: dict[str, object] = {
        "full_name": "example-labs/example.com-portal",
        "url": "https://github.com/example-labs/example.com-portal",
        "owner_login": "example-labs",
        "owner_type": "Organization",
        "owner_url": "https://github.com/example-labs",
        "description": "Customer portal for example.com",
        "homepage": "https://portal.example-labs.test",
        "language": "TypeScript",
        "topics": ("portal", "security"),
        "stars": 42,
        "forks": 3,
        "archived": False,
        "fork": False,
        "updated_at": "2026-01-01T00:00:00Z",
    }
    values.update(overrides)
    return GitHubRepository(**values)  # type: ignore[arg-type]


def _patch(
    monkeypatch: pytest.MonkeyPatch,
    repositories: tuple[GitHubRepository, ...],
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
        ) -> tuple[GitHubRepository, ...]:
            calls.append((query, max_results))
            if error is not None:
                raise error
            return repositories

    monkeypatch.setattr(github_module, "GitHubProvider", Fake)
    return calls


async def test_github_module_reports_public_repositories_and_organizations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repositories = (
        _repo(),
        _repo(
            full_name="analyst/example-recon-notes",
            url="https://github.com/analyst/example-recon-notes",
            owner_login="analyst",
            owner_type="User",
            owner_url="https://github.com/analyst",
            description="Notes about example.com reconnaissance",
            homepage=None,
            language="Python",
            topics=(),
            stars=7,
            forks=1,
        ),
    )
    calls = _patch(monkeypatch, repositories)

    result = await GitHubIntelModule().run(_context(providers=_providers()), GitHubIntelConfig())

    assert result.status is ModuleStatus.OK
    assert calls == [('"example.com" in:name,description is:public', 25)]
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {
        "https://github.com/example-labs/example.com-portal",
        "https://github.com/analyst/example-recon-notes",
        "example-labs",
    }
    assert assets["example-labs"].kind is AssetKind.ORGANIZATION
    assert assets["example-labs"].in_scope is False
    assert assets["https://github.com/example-labs/example.com-portal"].in_scope is False

    findings = {finding.asset_key: finding for finding in result.findings}
    portal = findings["https://github.com/example-labs/example.com-portal"]
    assert portal.type == "osint.github_repository"
    assert portal.confidence is Confidence.MEDIUM
    assert portal.evidence["owner_type"] == "Organization"
    assert portal.evidence["topics"] == ["portal", "security"]
    assert "github.com/example-labs/example.com-portal" in portal.references[0]
    notes = findings["https://github.com/analyst/example-recon-notes"]
    assert notes.confidence is Confidence.LOW

    assert result.metrics["results"] == 2
    assert result.metrics["repositories"] == 2
    assert result.metrics["organizations"] == 1
    assert any("anonymous search quota" in note for note in result.notes)


async def test_github_module_skips_when_the_provider_is_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _patch(monkeypatch, (_repo(),))

    result = await GitHubIntelModule().run(
        _context(providers=_providers(disabled=True)),
        GitHubIntelConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert calls == []


async def test_github_module_filters_forks_archived_and_irrelevant_results(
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

    result = await GitHubIntelModule().run(
        _context(providers=_providers()),
        GitHubIntelConfig(include_forks=False, include_archived=False),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets if asset.kind is AssetKind.URL] == [
        "https://github.com/example-labs/example.com-portal"
    ]
    assert result.metrics["filtered_forks"] == 1
    assert result.metrics["filtered_archived"] == 1
    assert result.metrics["filtered_irrelevant"] == 1
    assert any("fork(s)" in note for note in result.notes)
    assert any("archived" in note for note in result.notes)


async def test_github_module_can_include_forks_and_archived_repositories(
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
    )
    _patch(monkeypatch, repositories)

    result = await GitHubIntelModule().run(
        _context(providers=_providers()),
        GitHubIntelConfig(include_forks=True, include_archived=True),
    )

    assert result.metrics["repositories"] == 2
    assert result.metrics["filtered_forks"] == 0
    assert result.metrics["filtered_archived"] == 0


async def test_github_module_notes_when_no_public_repository_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch(monkeypatch, ())

    result = await GitHubIntelModule().run(_context(providers=_providers()), GitHubIntelConfig())

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.findings == ()
    assert any("no matching public repositories" in note for note in result.notes)


async def test_github_module_returns_partial_on_a_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch(monkeypatch, (), error=ProviderRateLimited("slow down"))

    result = await GitHubIntelModule().run(_context(providers=_providers()), GitHubIntelConfig())

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors[0].code == "provider.rate_limited"
    assert any("token_env" in note for note in result.notes)


async def test_github_module_fails_on_a_provider_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch(monkeypatch, (), error=ProviderError("broken"))

    result = await GitHubIntelModule().run(_context(providers=_providers()), GitHubIntelConfig())

    assert result.status is ModuleStatus.ERROR
    assert result.errors[0].code == "provider.error"


async def test_github_module_omits_the_anonymous_quota_note_with_a_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch(monkeypatch, (_repo(),))
    configured = AppConfig.from_mapping({"providers": {"github": {"token_env": "GITHUB_TOKEN"}}})
    secrets = SecretStore(configured, env={"GITHUB_TOKEN": "fake-token"})

    result = await GitHubIntelModule().run(
        _context(providers=_providers(secrets=secrets)),
        GitHubIntelConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert not any("anonymous search quota" in note for note in result.notes)


def test_github_config_bounds_and_types() -> None:
    with pytest.raises(ValueError, match="max_results"):
        GitHubIntelConfig(max_results=0)
    with pytest.raises(ValueError, match="max_results"):
        GitHubIntelConfig(max_results=101)
    with pytest.raises(ValueError, match="include_forks"):
        GitHubIntelConfig(include_forks="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="include_archived"):
        GitHubIntelConfig(include_archived="yes")  # type: ignore[arg-type]
