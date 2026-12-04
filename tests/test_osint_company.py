"""Unit tests for Wikipedia provider and osint.company module."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.models.enums import ModuleStatus
from reconforge.modules.osint.company import CompanyIntelConfig, CompanyIntelModule
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.runtime import ProviderRuntime
from reconforge.providers.wikipedia import (
    WikipediaPageSummary,
    parse_wikipedia_search,
)
from tests.support import make_guard, make_scope


def test_parse_wikipedia_search_valid() -> None:
    payload = {
        "query": {
            "search": [
                {
                    "title": "Example Corporation",
                    "snippet": 'Example Corporation is a <span class="searchmatch">technology</span> company.',
                }
            ]
        }
    }
    results = parse_wikipedia_search(payload)
    assert len(results) == 1
    assert results[0].title == "Example Corporation"
    assert results[0].url == "https://en.wikipedia.org/wiki/Example_Corporation"
    assert "technology" in results[0].extract


async def test_company_module_run() -> None:
    class FakeProvider:
        def __init__(self, runtime: ProviderRuntime) -> None:
            pass

        async def search_pages(
            self, query: str, max_results: int = 5
        ) -> tuple[WikipediaPageSummary, ...]:
            return (
                WikipediaPageSummary(
                    title="Example Corp",
                    url="https://en.wikipedia.org/wiki/Example_Corp",
                    extract="A tech firm",
                    description=None,
                    thumbnail_url=None,
                ),
            )

    guard, _resolver = make_guard(make_scope(domains=("example.com",)))
    runtime = ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings={"wikipedia": ProviderConfig(enabled=True)},
    )
    context = ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=CancellationToken(),
        logger=logging.getLogger("test.osint.company"),
        target="example.com",
        providers=runtime,
    )

    import reconforge.modules.osint.company as company_module

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(company_module, "WikipediaProvider", FakeProvider)

    module = CompanyIntelModule()
    result = await module.run(context, CompanyIntelConfig())

    assert result.status is ModuleStatus.OK
    assert len(result.findings) == 1
    assert result.findings[0].type == "osint.company_profile"
    assert result.findings[0].evidence["title"] == "Example Corp"
    monkeypatch.undo()
