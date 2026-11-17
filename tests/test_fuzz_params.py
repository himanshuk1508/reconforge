"""Parameter discovery bounds, baseline/control comparison, and URL building."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import cast
from urllib.parse import parse_qsl, urlsplit

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.fuzz._shared import (
    load_parameter_wordlist,
    normalize_parameter,
)
from reconforge.modules.fuzz.params import (
    FuzzParamsModule,
    ParameterConfig,
    normalize_parameter_value,
    parameter_url,
)
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope

Responder = Callable[[str], tuple[int, bytes]]


class FakeHttp:
    """Answers with a responder callback and records every request."""

    def __init__(self, responder: Responder) -> None:
        self.responder = responder
        self.calls: list[tuple[str, str, int | None]] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        max_redirects: int | None = None,
    ) -> HttpResult:
        self.calls.append((method, url, max_redirects))
        status_code, body = self.responder(url)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": "text/html"},
            content=body,
        )


class FailingHttp:
    async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
        raise NetworkError("simulated failure")


def _context(
    http: FakeHttp | FailingHttp,
    *,
    target: str = "example.com",
    known_assets: tuple[Asset, ...] = (),
    methods: tuple[str, ...] = ("GET",),
) -> ExecutionContext:
    guard, resolver = make_guard(
        make_scope(domains=("example.com",), methods=methods),
        {"example.com": ["93.184.216.34"]},
    )
    return ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, http),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.fuzz.params"),
        target=target,
        known_assets=known_assets,
    )


def _wordlist(tmp_path: Path, *words: str) -> str:
    path = tmp_path / "params.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(path)


def _query(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))


async def test_finds_parameter_that_changes_the_response(tmp_path: Path) -> None:
    def responder(url: str) -> tuple[int, bytes]:
        if _query(url).get("q") == "reconforge":
            return 200, b"<h1>Search results for reconforge</h1>"
        return 200, b"<h1>Search page</h1>"

    http = FakeHttp(responder)
    endpoint = Asset.create(AssetKind.URL, "https://example.com/search")

    result = await FuzzParamsModule().run(
        _context(http, known_assets=(endpoint,)),
        ParameterConfig(
            wordlist=_wordlist(tmp_path, "q", "page"),
            include_bundled=False,
            max_endpoints=1,
            max_params=2,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets] == [
        "GET https://example.com/search?q=reconforge"
    ]
    assert result.assets[0].kind is AssetKind.ENDPOINT
    assert result.assets[0].attributes["parameter"] == "q"
    assert result.assets[0].attributes["parameter_value"] == "reconforge"
    assert result.metrics["baseline_requests"] == 2
    assert result.metrics["control_requests"] == 1
    assert result.metrics["requests"] == 2
    assert result.metrics["discovered"] == 1
    assert result.metrics["unchanged"] == 1
    assert any("in-scope URL asset" in note for note in result.notes)


async def test_ignores_pages_that_change_for_any_query(tmp_path: Path) -> None:
    def responder(url: str) -> tuple[int, bytes]:
        names = [name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        if any(name.startswith("reconforge-") for name in names):
            return 200, b"<h1>Generic query response</h1>"
        return 200, b"<h1>Search page</h1>"

    http = FakeHttp(responder)

    result = await FuzzParamsModule().run(
        _context(http),
        ParameterConfig(
            wordlist=_wordlist(tmp_path, "q"),
            include_bundled=False,
            max_endpoints=1,
            max_params=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.findings == ()
    assert result.metrics["discovered"] == 0
    assert result.metrics["unchanged"] == 1
    assert result.metrics["control_requests"] == 1


async def test_skips_unstable_baseline(tmp_path: Path) -> None:
    counter = 0
    labels = ("alpha", "beta", "gamma")

    def responder(url: str) -> tuple[int, bytes]:
        nonlocal counter
        counter += 1
        return 200, f"<h1>Page {labels[counter % 3]}</h1>".encode()

    result = await FuzzParamsModule().run(
        _context(FakeHttp(responder)),
        ParameterConfig(
            wordlist=_wordlist(tmp_path, "q"),
            include_bundled=False,
            max_endpoints=1,
            max_params=1,
            baseline_samples=2,
        ),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "stable baseline" in (result.notes[0] if result.notes else "")


async def test_requires_get_in_scope(tmp_path: Path) -> None:
    result = await FuzzParamsModule().run(
        _context(FakeHttp(lambda url: (200, b"ok")), methods=("HEAD",)),
        ParameterConfig(wordlist=_wordlist(tmp_path, "q"), include_bundled=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_skips_without_a_baseline(tmp_path: Path) -> None:
    result = await FuzzParamsModule().run(
        _context(FailingHttp()),
        ParameterConfig(
            wordlist=_wordlist(tmp_path, "q"),
            include_bundled=False,
            max_endpoints=1,
            baseline_samples=2,
        ),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_preserves_existing_query_parameters(tmp_path: Path) -> None:
    def responder(url: str) -> tuple[int, bytes]:
        query = _query(url)
        if query.get("q") == "reconforge" and query.get("lang") == "en":
            return 200, b"<h1>Localized results</h1>"
        return 200, b"<h1>Search page</h1>"

    http = FakeHttp(responder)
    endpoint = Asset.create(AssetKind.URL, "https://example.com/search?lang=en")

    result = await FuzzParamsModule().run(
        _context(http, known_assets=(endpoint,)),
        ParameterConfig(
            wordlist=_wordlist(tmp_path, "q"),
            include_bundled=False,
            max_endpoints=1,
            max_params=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert [asset.value for asset in result.assets] == [
        "GET https://example.com/search?lang=en&q=reconforge"
    ]


async def test_skips_parameter_already_present_on_the_endpoint(tmp_path: Path) -> None:
    http = FakeHttp(lambda url: (200, b"<h1>Search page</h1>"))
    endpoint = Asset.create(AssetKind.URL, "https://example.com/search?q=old")

    result = await FuzzParamsModule().run(
        _context(http, known_assets=(endpoint,)),
        ParameterConfig(
            wordlist=_wordlist(tmp_path, "q"),
            include_bundled=False,
            max_endpoints=1,
            max_params=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.assets == ()
    assert result.metrics["requests"] == 0
    assert result.metrics["unchanged"] == 1


def test_parameter_url_appends_and_encodes() -> None:
    assert (
        parameter_url("https://example.com/search?lang=en", "q", "recon forge")
        == "https://example.com/search?lang=en&q=recon+forge"
    )
    assert parameter_url("https://example.com/", "filter[]", "x") == (
        "https://example.com/?filter%5B%5D=x"
    )


def test_parameter_name_and_value_normalization() -> None:
    assert normalize_parameter("q") == "q"
    assert normalize_parameter("filter[]") == "filter[]"
    assert normalize_parameter("# comment") is None
    assert normalize_parameter("bad name") is None
    assert normalize_parameter("") is None
    assert normalize_parameter_value("  reconforge  ") == "reconforge"
    with pytest.raises(ValueError, match="between 1 and 64"):
        normalize_parameter_value("")
    with pytest.raises(ValueError, match="control"):
        normalize_parameter_value("bad\nvalue")


async def test_parameter_wordlist_loading(tmp_path: Path) -> None:
    path = _wordlist(tmp_path, "q", "# comment", "bad name", "filter[]", "q")

    words = await load_parameter_wordlist(
        include_bundled=False,
        path=path,
        limit=10,
    )

    assert words == ("q", "filter[]")


def test_parameter_config_bounds() -> None:
    assert ParameterConfig(value="  lab  ").value == "lab"
    with pytest.raises(ValueError, match="either"):
        ParameterConfig(include_bundled=False)
    with pytest.raises(ValueError, match="max_endpoints"):
        ParameterConfig(max_endpoints=0)
    with pytest.raises(ValueError, match="max_params"):
        ParameterConfig(max_params=0)
    with pytest.raises(ValueError, match="concurrency"):
        ParameterConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        ParameterConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        ParameterConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_redirects"):
        ParameterConfig(max_redirects=6)
    with pytest.raises(ValueError, match="max_body_bytes"):
        ParameterConfig(max_body_bytes=1024)
