"""Cloud provider parsing, credentials, and cache separation."""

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
from reconforge.providers.cloud import CloudProvider, parse_cloud_repositories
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


def test_cloud_parser_keeps_only_public_repositories() -> None:
    repositories = parse_cloud_repositories(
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
    assert first.description == "Customer portal for example.com"
    assert first.homepage == "https://portal.example-labs.test"
    assert first.language == "TypeScript"
    assert (first.stars, first.forks) == (42, 3)
    assert first.archived is False
    assert first.fork is False


@pytest.mark.parametrize("payload", [[], {"items": "not-a-list"}])
def test_cloud_parser_rejects_malformed_payloads(payload: object) -> None:
    with pytest.raises(ProviderMalformedResponse):
        parse_cloud_repositories(payload)


async def test_cloud_provider_sends_a_bounded_anonymous_search() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_fixture("github_search.json"))

    provider = CloudProvider(_runtime(handler))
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


async def test_cloud_provider_respects_the_enabled_flag() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"items": []})

    provider = CloudProvider(
        _runtime(
            handler,
            settings={"cloud": ProviderConfig(enabled=False)},
        )
    )
    with pytest.raises(ProviderError, match="disabled"):
        await provider.search_repositories("example.com")
    assert calls == []
