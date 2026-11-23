"""Recursive directory discovery: depth caps, baselines, and child selection."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.fuzz._shared import ProbeHit
from reconforge.modules.fuzz.recursive import (
    FuzzRecursiveModule,
    RecursiveConfig,
    child_directory,
)
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


class FakeHttp:
    """Returns per-URL status, body, and content type."""

    def __init__(
        self,
        routes: dict[str, tuple[int, bytes, str]] | None = None,
        default: tuple[int, bytes, str] = (404, b"not found", "text/html"),
        *,
        fail_all: bool = False,
    ) -> None:
        self.routes = routes or {}
        self.default = default
        self.fail_all = fail_all
        self.calls: list[tuple[str, str]] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        max_redirects: int | None = None,
    ) -> HttpResult:
        del headers, content
        self.calls.append((method, url))
        if self.fail_all:
            raise NetworkError("simulated failure")
        status_code, body, content_type = self.routes.get(url, self.default)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": content_type},
            content=body,
        )


def _context(
    http: FakeHttp,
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
        logger=logging.getLogger("test.fuzz.recursive"),
        target=target,
        known_assets=known_assets,
    )


def _wordlist(tmp_path: Path, *words: str) -> str:
    path = tmp_path / "paths.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(path)


def _page_asset() -> Asset:
    return Asset.create(AssetKind.URL, "https://example.com/")


async def test_recursive_discovers_a_child_directory(tmp_path: Path) -> None:
    http = FakeHttp(
        {
            "https://example.com/admin": (200, b"<h1>Admin</h1>", "text/html"),
            "https://example.com/admin/login": (200, b"<h1>Login</h1>", "text/html"),
        }
    )

    result = await FuzzRecursiveModule().run(
        _context(http, known_assets=(_page_asset(),)),
        RecursiveConfig(
            wordlist=_wordlist(tmp_path, "admin", "login"),
            include_bundled=False,
            max_depth=1,
            max_directories=5,
            max_candidates=20,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    values = {asset.value for asset in result.assets}
    assert values == {
        "https://example.com/admin",
        "https://example.com/admin/login",
    }
    for asset in result.assets:
        assert asset.kind is AssetKind.URL
        assert asset.attributes["source"] == "fuzz.recursive"
    assert result.metrics["discovered"] == 2
    assert result.metrics["levels"] == 2
    assert result.metrics["directories"] == 2
    assert result.metrics["candidates"] == 4
    assert ("GET", "https://example.com/admin/login") in http.calls
    assert result.findings[0].type == "fuzz.recursive"
    assert result.findings[0].confidence.value == "medium"


async def test_recursive_does_not_descend_into_file_paths(tmp_path: Path) -> None:
    http = FakeHttp(
        {
            "https://example.com/app.js": (200, b"console.log(1)", "application/javascript"),
        }
    )

    result = await FuzzRecursiveModule().run(
        _context(http, known_assets=(_page_asset(),)),
        RecursiveConfig(
            wordlist=_wordlist(tmp_path, "app.js"),
            include_bundled=False,
            max_depth=2,
            max_candidates=20,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert {asset.value for asset in result.assets} == {"https://example.com/app.js"}
    assert result.metrics["levels"] == 1
    assert result.metrics["directories"] == 1


async def test_recursive_depth_zero_probes_only_the_seeds(tmp_path: Path) -> None:
    http = FakeHttp({"https://example.com/admin": (200, b"<h1>Admin</h1>", "text/html")})

    result = await FuzzRecursiveModule().run(
        _context(http, known_assets=(_page_asset(),)),
        RecursiveConfig(
            wordlist=_wordlist(tmp_path, "admin"),
            include_bundled=False,
            max_depth=0,
            max_candidates=5,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert {asset.value for asset in result.assets} == {"https://example.com/admin"}
    assert result.metrics["levels"] == 1
    assert not any(url.startswith("https://example.com/admin/") for _, url in http.calls)


async def test_recursive_stops_at_the_directory_cap(tmp_path: Path) -> None:
    http = FakeHttp(
        {
            "https://example.com/one": (200, b"<h1>One</h1>", "text/html"),
            "https://example.com/two": (200, b"<h1>Two</h1>", "text/html"),
        }
    )

    result = await FuzzRecursiveModule().run(
        _context(http, known_assets=(_page_asset(),)),
        RecursiveConfig(
            wordlist=_wordlist(tmp_path, "one", "two"),
            include_bundled=False,
            max_depth=1,
            max_directories=2,
            max_candidates=20,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.metrics["directories"] == 2
    assert result.metrics["truncated"] == 1.0
    assert any("configured depth or candidate limit" in note for note in result.notes)


async def test_recursive_requires_get_in_scope(tmp_path: Path) -> None:
    result = await FuzzRecursiveModule().run(
        _context(FakeHttp(), methods=("HEAD",)),
        RecursiveConfig(wordlist=_wordlist(tmp_path, "admin"), include_bundled=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_recursive_skips_without_a_baseline(tmp_path: Path) -> None:
    result = await FuzzRecursiveModule().run(
        _context(FakeHttp(fail_all=True), known_assets=(_page_asset(),)),
        RecursiveConfig(
            wordlist=_wordlist(tmp_path, "admin"),
            include_bundled=False,
            max_candidates=5,
            baseline_samples=2,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.metrics["skipped_seeds"] == 1
    assert any("no baseline" in note for note in result.notes)


async def test_recursive_skips_when_the_wordlist_is_empty(tmp_path: Path) -> None:
    result = await FuzzRecursiveModule().run(
        _context(FakeHttp()),
        RecursiveConfig(wordlist=_wordlist(tmp_path, "# comment"), include_bundled=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "wordlist" in (result.notes[0] if result.notes else "")


async def test_recursive_uses_url_assets_for_seeds(tmp_path: Path) -> None:
    http = FakeHttp({"https://example.com/app/api/health": (200, b"<h1>ok</h1>", "text/html")})
    asset = Asset.create(AssetKind.URL, "https://example.com/app/")

    result = await FuzzRecursiveModule().run(
        _context(http, known_assets=(asset,)),
        RecursiveConfig(
            wordlist=_wordlist(tmp_path, "api/health"),
            include_bundled=False,
            max_depth=0,
            max_candidates=5,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert {asset.value for asset in result.assets} == {"https://example.com/app/api/health"}
    assert ("GET", "https://example.com/app/api/health") in http.calls


def _hit(
    *,
    final_url: str,
    status_code: int = 200,
    content_type: str = "text/html",
) -> ProbeHit:
    return ProbeHit(
        url=final_url,
        seed="https://example.com/",
        candidate="admin",
        status_code=status_code,
        content_type=content_type,
        length=10,
        digest="0" * 64,
        final_url=final_url,
        redirects=(),
        elapsed_ms=1.0,
        prefix=b"",
    )


def test_child_directory_accepts_pages_and_redirects() -> None:
    assert child_directory(_hit(final_url="https://example.com/admin")) == (
        "https://example.com/admin/"
    )
    assert child_directory(_hit(final_url="https://example.com/admin/")) == (
        "https://example.com/admin/"
    )
    assert child_directory(_hit(final_url="https://example.com/admin", status_code=301)) == (
        "https://example.com/admin/"
    )


def test_child_directory_rejects_files_and_non_html() -> None:
    assert child_directory(_hit(final_url="https://example.com/app.js")) is None
    assert child_directory(_hit(final_url="https://example.com/archive.tar.gz")) is None
    assert (
        child_directory(
            _hit(final_url="https://example.com/data", content_type="application/octet-stream")
        )
        is None
    )


def test_recursive_config_bounds() -> None:
    assert RecursiveConfig(max_depth=2).max_depth == 2
    with pytest.raises(ValueError, match="either"):
        RecursiveConfig(include_bundled=False)
    with pytest.raises(ValueError, match="max_depth"):
        RecursiveConfig(max_depth=4)
    with pytest.raises(ValueError, match="max_directories"):
        RecursiveConfig(max_directories=0)
    with pytest.raises(ValueError, match="max_candidates"):
        RecursiveConfig(max_candidates=0)
    with pytest.raises(ValueError, match="concurrency"):
        RecursiveConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        RecursiveConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        RecursiveConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_redirects"):
        RecursiveConfig(max_redirects=4)
    with pytest.raises(ValueError, match="max_body_bytes"):
        RecursiveConfig(max_body_bytes=1024)
