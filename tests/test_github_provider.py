"""GitHub provider parsing, credentials, and cache separation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.config.secrets import SecretStore
from reconforge.core.errors import ProviderError, ProviderMalformedResponse
from reconforge.providers.cache import MemoryProviderCache
from reconforge.providers.github import GitHubProvider, parse_github_repositories
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.runtime import ProviderRuntime

FIXTURES = Path(__file__).parent / "fixtures" / "osint"


def _fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _runtime(
    handler,
    *,
    cache: MemoryProviderCache | None = None,
    secrets: SecretStore | None = None,
    settings: dict[str, ProviderConfig] | None = None,
) -> ProviderRuntime:
    return ProviderRuntime(
        http=ProviderHttpClient(
            httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            max_response_bytes=1024 * 1024,
        ),
        cache=cache or MemoryProviderCache(),
        settings=settings or {},
        secrets=secrets,
    )


def test_github_parser_keeps_only_public_repositories() -> None:
    repositories = parse_github_repositories(
        _fixture("github_search.json"),
        max_results=100,
    )

    assert [repository.full_name for repository in repositories] == [
        "example-labs/example.com-portal",
        "analyst/example-recon-notes",
        "example-labs/example.com-fork",
        "example-labs/legacy-example.com",
        "noise/unrelated",
    ]
    first = repositories[0]
    assert first.url == "https://github.com/example-labs/example.com-portal"
    assert first.owner_login == "example-labs"
    assert first.owner_type == "Organization"
    assert first.owner_url == "https://github.com/example-labs"
    assert first.description == "Customer portal for example.com"
    assert first.homepage == "https://portal.example-labs.test"
    assert first.language == "TypeScript"
    assert first.topics == ("security", "portal")
    assert (first.stars, first.forks) == (42, 3)
    assert first.archived is False
    assert first.fork is False
    assert first.updated_at == "2026-01-01T00:00:00Z"


def test_github_parser_rejects_unsafe_homepages_and_honours_the_cap() -> None:
    repositories = parse_github_repositories(
        _fixture("github_search.json"),
        max_results=100,
    )

    archived = next(repository for repository in repositories if repository.archived)
    assert archived.homepage is None
    assert repositories[1].homepage is None

    capped = parse_github_repositories(_fixture("github_search.json"), max_results=2)
    assert len(capped) == 2


@pytest.mark.parametrize("payload", [[], {"items": "not-a-list"}])
def test_github_parser_rejects_malformed_payloads(payload: object) -> None:
    with pytest.raises(ProviderMalformedResponse):
        parse_github_repositories(payload)


def test_github_parser_tolerates_a_missing_owner_type() -> None:
    repositories = parse_github_repositories(
        {"items": [{"full_name": "owner/name", "private": False, "owner": {"login": "owner"}}]}
    )

    assert repositories[0].owner_type == "Unknown"


@pytest.mark.parametrize(
    "item",
    [
        {"full_name": "../name", "private": False, "owner": {"login": "owner"}},
        {"full_name": "owner/.", "private": False, "owner": {"login": "owner"}},
        {"full_name": "owner/name", "private": False, "owner": {"login": "bad.login"}},
    ],
)
def test_github_parser_skips_unsafe_repository_names(item: object) -> None:
    assert parse_github_repositories({"items": [item]}) == ()


@pytest.mark.parametrize("max_results", [0, 101])
def test_github_parser_rejects_an_out_of_range_cap(max_results: int) -> None:
    with pytest.raises(ValueError, match="max_results"):
        parse_github_repositories({"items": []}, max_results=max_results)


async def test_github_provider_sends_a_bounded_anonymous_search() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_fixture("github_search.json"))

    provider = GitHubProvider(_runtime(handler))
    repositories = await provider.search_repositories(
        '"example.com" in:name,description',
        max_results=5,
    )
    cached = await provider.search_repositories(
        '"example.com" in:name,description',
        max_results=5,
    )

    assert len(repositories) == 5
    assert repositories == cached
    assert len(requests) == 1
    request = requests[0]
    assert request.url.host == "api.github.com"
    assert request.url.path == "/search/repositories"
    assert request.url.params["q"] == '"example.com" in:name,description'
    assert request.url.params["per_page"] == "5"
    assert request.headers["accept"] == "application/vnd.github+json"
    assert request.headers["x-github-api-version"] == "2022-11-28"
    assert "authorization" not in request.headers


async def test_github_token_and_anonymous_searches_use_separate_cache_entries() -> None:
    cache = MemoryProviderCache()
    authorizations: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        authorizations.append(request.headers.get("authorization"))
        return httpx.Response(200, json=_fixture("github_search.json"))

    configured = AppConfig.from_mapping({"providers": {"github": {"token_env": "GITHUB_TOKEN"}}})
    authenticated = SecretStore(configured, env={"GITHUB_TOKEN": "fake-token"})
    anonymous = SecretStore(configured, env={})

    token_provider = GitHubProvider(_runtime(handler, cache=cache, secrets=authenticated))
    anon_provider = GitHubProvider(_runtime(handler, cache=cache, secrets=anonymous))

    await token_provider.search_repositories("example.com")
    await token_provider.search_repositories("example.com")
    await anon_provider.search_repositories("example.com")
    await anon_provider.search_repositories("example.com")

    assert authorizations == ["Bearer fake-token", None]


async def test_github_provider_respects_the_enabled_flag() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"items": []})

    provider = GitHubProvider(
        _runtime(
            handler,
            settings={"github": ProviderConfig(enabled=False)},
        )
    )
    with pytest.raises(ProviderError, match="disabled"):
        await provider.search_repositories("example.com")
    assert calls == []


async def test_github_provider_rejects_invalid_arguments_without_a_request() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"items": []})

    provider = GitHubProvider(_runtime(handler))
    with pytest.raises(ValueError, match="query"):
        await provider.search_repositories("   ")
    with pytest.raises(ValueError, match="max_results"):
        await provider.search_repositories("example.com", max_results=0)
    with pytest.raises(ValueError, match="max_results"):
        await provider.search_repositories("example.com", max_results=101)
    assert calls == []
