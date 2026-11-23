"""JavaScript endpoint extraction: script collection, parsing, and scope checks."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.fuzz.javascript import (
    FuzzJavaScriptModule,
    ScriptConfig,
    endpoint_references,
    inline_scripts,
    script_sources,
)
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope

PAGE = b"""<html><body>
<script src="/static/app.js"></script>
<script>const users = "/api/v1/users";</script>
</body></html>
"""
SCRIPT = b"""const orders = "/api/v1/orders";
const absolute = "https://example.com/api/v1/absolute";
const external = "https://evil.example.net/steal";
const template = "/api/v1/users/${id}";
const asset = "/assets/logo.png";
"""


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
    domains: tuple[str, ...] = ("example.com",),
) -> ExecutionContext:
    guard, resolver = make_guard(
        make_scope(domains=domains, methods=methods),
        {"example.com": ["93.184.216.34"]},
    )
    return ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, http),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.fuzz.javascript"),
        target=target,
        known_assets=known_assets,
    )


def _url(value: str) -> Asset:
    return Asset.create(AssetKind.URL, value)


async def test_javascript_extracts_external_and_inline_references() -> None:
    http = FakeHttp(
        {
            "https://example.com/": (200, PAGE, "text/html; charset=utf-8"),
            "https://example.com/static/app.js": (200, SCRIPT, "application/javascript"),
        }
    )

    result = await FuzzJavaScriptModule().run(
        _context(http, known_assets=(_url("https://example.com/"),)),
        ScriptConfig(max_pages=1, max_scripts=5, concurrency=1),
    )

    assert result.status is ModuleStatus.OK
    values = {asset.value for asset in result.assets}
    assert values == {
        "https://example.com/api/v1/users",
        "https://example.com/api/v1/orders",
        "https://example.com/api/v1/absolute",
    }
    by_url = {asset.value: asset for asset in result.assets}
    orders = by_url["https://example.com/api/v1/orders"]
    assert orders.kind is AssetKind.URL
    assert orders.attributes["source"] == "fuzz.js"
    assert orders.attributes["from_javascript"] is True
    assert orders.attributes["endpoint_reference"] is True
    assert orders.attributes["discovered_from"] == "https://example.com/static/app.js"
    assert result.metrics["pages"] == 1
    assert result.metrics["scripts"] == 2
    assert result.metrics["endpoints"] == 3
    assert result.metrics["out_of_scope"] == 1
    assert result.findings[0].type == "fuzz.js"
    assert result.findings[0].severity.value == "info"


async def test_javascript_collects_scripts_from_the_target_root() -> None:
    http = FakeHttp(
        {
            "https://example.com/": (200, PAGE, "text/html"),
            "https://example.com/static/app.js": (200, SCRIPT, "text/javascript"),
        }
    )

    result = await FuzzJavaScriptModule().run(
        _context(http),
        ScriptConfig(max_pages=1, max_scripts=5, concurrency=1, include_inline=False),
    )

    assert result.status is ModuleStatus.OK
    values = {asset.value for asset in result.assets}
    assert values == {
        "https://example.com/api/v1/orders",
        "https://example.com/api/v1/absolute",
    }
    assert ("GET", "https://example.com/static/app.js") in http.calls


async def test_javascript_reads_script_assets_directly() -> None:
    http = FakeHttp(
        {
            "https://example.com/app.js": (200, SCRIPT, "application/ecmascript"),
        }
    )

    result = await FuzzJavaScriptModule().run(
        _context(http, known_assets=(_url("https://example.com/app.js"),)),
        ScriptConfig(max_pages=1, max_scripts=1, concurrency=1, include_inline=False),
    )

    assert result.status is ModuleStatus.OK
    assert {asset.value for asset in result.assets} == {
        "https://example.com/api/v1/orders",
        "https://example.com/api/v1/absolute",
    }
    assert result.metrics["script_requests"] == 1


async def test_javascript_requires_get_in_scope() -> None:
    result = await FuzzJavaScriptModule().run(
        _context(FakeHttp(), methods=("HEAD",)),
        ScriptConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_javascript_reports_failed_page_requests() -> None:
    result = await FuzzJavaScriptModule().run(
        _context(FakeHttp(fail_all=True), known_assets=(_url("https://example.com/"),)),
        ScriptConfig(max_pages=1, concurrency=1),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.metrics["page_failures"] == 1
    assert any("failed before a response" in note for note in result.notes)


async def test_javascript_truncates_at_the_script_limit() -> None:
    page = (
        b"<script src='/a.js'></script><script src='/b.js'></script><script src='/c.js'></script>"
    )
    http = FakeHttp(
        {
            "https://example.com/": (200, page, "text/html"),
            "https://example.com/a.js": (200, b'"/api/a"', "application/javascript"),
            "https://example.com/b.js": (200, b'"/api/b"', "application/javascript"),
            "https://example.com/c.js": (200, b'"/api/c"', "application/javascript"),
        }
    )

    result = await FuzzJavaScriptModule().run(
        _context(http, known_assets=(_url("https://example.com/"),)),
        ScriptConfig(max_pages=1, max_scripts=2, concurrency=1, include_inline=False),
    )

    assert {asset.value for asset in result.assets} == {
        "https://example.com/api/a",
        "https://example.com/api/b",
    }
    assert result.metrics["script_requests"] == 2
    assert result.metrics["truncated"] == 1.0


def test_script_sources_only_return_http_urls() -> None:
    html = (
        "<script src='/a.js'></script>"
        '<script src="https://cdn.example.com/b.js"></script>'
        '<script src="data:text/javascript,alert(1)"></script>'
        '<script src="/a.js"></script>'
        "<script>inline()</script>"
    )

    assert script_sources(html, "https://example.com/", 10) == (
        "https://example.com/a.js",
        "https://cdn.example.com/b.js",
    )
    assert script_sources(html, "https://example.com/", 1) == ("https://example.com/a.js",)
    with pytest.raises(ValueError, match="limit"):
        script_sources(html, "https://example.com/", 0)


def test_inline_scripts_are_bounded_and_skip_empty_blocks() -> None:
    html = "<script> </script><script>a();</script><script>b();</script>"

    assert inline_scripts(html, 100) == ("a();", "b();")
    assert inline_scripts(html, 3) == ("a()",)
    with pytest.raises(ValueError, match="limit"):
        inline_scripts(html, 0)


def test_endpoint_references_filter_static_and_template_paths() -> None:
    script = (
        'const a = "/api/users";'
        'const b = "/static/logo.png";'
        'const c = "/api/users/${id}";'
        'const d = "//cdn.example.com/api";'
        'const e = "/";'
        'const f = "/api/users";'
    )

    assert endpoint_references(script, "https://example.com/app.js", 10) == (
        "https://example.com/api/users",
        "https://cdn.example.com/api",
    )
    assert endpoint_references(script, "https://example.com/app.js", 1) == (
        "https://example.com/api/users",
    )
    with pytest.raises(ValueError, match="limit"):
        endpoint_references(script, "https://example.com/app.js", 0)


def test_endpoint_references_unescape_slashes_and_reject_bad_bases() -> None:
    script = r'const a = "\/api\/v1\/items";'

    assert endpoint_references(script, "https://example.com/app.js", 5) == (
        "https://example.com/api/v1/items",
    )
    assert endpoint_references(script, "/relative/app.js", 5) == ()


def test_script_config_bounds() -> None:
    assert ScriptConfig(max_pages=2).max_pages == 2
    with pytest.raises(ValueError, match="max_pages"):
        ScriptConfig(max_pages=0)
    with pytest.raises(ValueError, match="max_scripts"):
        ScriptConfig(max_scripts=0)
    with pytest.raises(ValueError, match="max_extracted"):
        ScriptConfig(max_extracted=0)
    with pytest.raises(ValueError, match="max_script_bytes"):
        ScriptConfig(max_script_bytes=1024)
    with pytest.raises(ValueError, match="max_html_bytes"):
        ScriptConfig(max_html_bytes=1024)
    with pytest.raises(ValueError, match="max_inline_bytes"):
        ScriptConfig(max_inline_bytes=1024)
    with pytest.raises(ValueError, match="include_inline"):
        ScriptConfig(include_inline="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="concurrency"):
        ScriptConfig(concurrency=0)
    with pytest.raises(ValueError, match="max_redirects"):
        ScriptConfig(max_redirects=4)
