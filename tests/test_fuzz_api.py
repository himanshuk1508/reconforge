"""API document discovery: parsing, soft-404 filtering, and endpoint recording."""

from __future__ import annotations

import json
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
from reconforge.modules.fuzz._shared import load_api_wordlist
from reconforge.modules.fuzz.api import (
    ApiConfig,
    FuzzApiModule,
    endpoint_url,
    parse_api_document,
)
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


class FakeHttp:
    """Returns configured responses with an optional content type."""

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
        logger=logging.getLogger("test.fuzz.api"),
        target=target,
        known_assets=known_assets,
    )


def _wordlist(tmp_path: Path, *words: str) -> str:
    path = tmp_path / "api.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(path)


async def test_api_discovery_parses_openapi_json(tmp_path: Path) -> None:
    schema = {
        "openapi": "3.0.3",
        "info": {"title": "Lab API"},
        "paths": {
            "/users": {"get": {"operationId": "list"}, "post": {"operationId": "create"}},
            "/users/{id}": {"get": {"operationId": "read"}},
            "/health": {"summary": "not an HTTP method"},
            "/parameters": {"parameters": []},
        },
    }
    http = FakeHttp(
        {
            "https://example.com/openapi.json": (
                200,
                json.dumps(schema).encode(),
                "application/json",
            )
        }
    )

    result = await FuzzApiModule().run(
        _context(http),
        ApiConfig(
            wordlist=_wordlist(tmp_path, "openapi.json"),
            include_bundled=False,
            max_candidates=2,
            max_seeds=1,
            max_endpoints=20,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    values = {asset.value for asset in result.assets}
    assert values == {
        "https://example.com/openapi.json",
        "GET https://example.com/users",
        "POST https://example.com/users",
        "GET https://example.com/users/{id}",
    }
    by_url = {asset.value: asset for asset in result.assets}
    document = by_url["https://example.com/openapi.json"]
    assert document.kind is AssetKind.URL
    assert document.attributes["document_kind"] == "openapi"
    assert document.attributes["document_version"] == "3.0.3"
    assert document.attributes["title"] == "Lab API"
    assert document.attributes["endpoint_count"] == 3
    endpoint = by_url["POST https://example.com/users"]
    assert endpoint.kind is AssetKind.ENDPOINT
    assert endpoint.attributes["document_url"] == "https://example.com/openapi.json"
    assert endpoint.attributes["method"] == "POST"
    assert result.metrics["documents"] == 1
    assert result.metrics["endpoints"] == 3
    assert result.metrics["requests"] == 1
    assert result.findings[0].type == "fuzz.api"
    assert result.findings[0].confidence.value == "high"


async def test_api_discovery_parses_swagger_yaml_with_base_path(tmp_path: Path) -> None:
    document = (
        "swagger: '2.0'\n"
        "info:\n"
        "  title: Legacy API\n"
        "basePath: /api/v1\n"
        "paths:\n"
        "  /pets:\n"
        "    get: {}\n"
    )
    http = FakeHttp(
        {
            "https://example.com/swagger.yaml": (
                200,
                document.encode(),
                "application/yaml",
            )
        }
    )

    result = await FuzzApiModule().run(
        _context(http),
        ApiConfig(
            wordlist=_wordlist(tmp_path, "swagger.yaml"),
            include_bundled=False,
            max_candidates=2,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    values = {asset.value for asset in result.assets}
    assert values == {
        "https://example.com/swagger.yaml",
        "GET https://example.com/api/v1/pets",
    }
    assert all("/api/v1/pets" not in url for _, url, _ in http.calls)
    by_url = {asset.value: asset for asset in result.assets}
    assert by_url["GET https://example.com/api/v1/pets"].attributes["base_path"] == "/api/v1"


async def test_api_discovery_rejects_generic_json_and_soft_404(tmp_path: Path) -> None:
    http = FakeHttp(
        {
            "https://example.com/openapi.json": (
                200,
                b'{"hello": "world"}',
                "application/json",
            )
        },
        default=(200, b"<h1>Page not found</h1>", "text/html"),
    )

    result = await FuzzApiModule().run(
        _context(http),
        ApiConfig(
            wordlist=_wordlist(tmp_path, "openapi.json", "swagger.json"),
            include_bundled=False,
            max_candidates=2,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.findings == ()
    assert result.metrics["documents"] == 0
    assert result.metrics["endpoints"] == 0
    assert result.metrics["invalid"] == 1
    assert result.metrics["soft_404"] == 1
    assert any("did not parse" in note for note in result.notes)


async def test_api_discovery_skips_oversized_documents(tmp_path: Path) -> None:
    schema = {
        "openapi": "3.0.0",
        "paths": {"/padding": {"get": {}}},
        "padding": "x" * 5000,
    }
    http = FakeHttp(
        {
            "https://example.com/openapi.json": (
                200,
                json.dumps(schema).encode(),
                "application/json",
            )
        }
    )

    result = await FuzzApiModule().run(
        _context(http),
        ApiConfig(
            wordlist=_wordlist(tmp_path, "openapi.json"),
            include_bundled=False,
            max_candidates=1,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
            max_body_bytes=4096,
            max_document_bytes=4096,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.metrics["oversized"] == 1
    assert any("size limit" in note for note in result.notes)


async def test_api_discovery_requires_get_in_scope(tmp_path: Path) -> None:
    result = await FuzzApiModule().run(
        _context(FakeHttp(), methods=("HEAD",)),
        ApiConfig(wordlist=_wordlist(tmp_path, "openapi.json"), include_bundled=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_api_discovery_skips_without_a_baseline(tmp_path: Path) -> None:
    result = await FuzzApiModule().run(
        _context(FakeHttp(fail_all=True)),
        ApiConfig(
            wordlist=_wordlist(tmp_path, "openapi.json"),
            include_bundled=False,
            baseline_samples=2,
            max_seeds=1,
        ),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


def test_api_document_parser_rejects_invalid_and_unsafe_paths() -> None:
    document = parse_api_document(
        json.dumps(
            {
                "openapi": "3.1.0",
                "paths": {
                    "/a": {"get": {}, "post": {}},
                    "../escape": {"get": {}},
                    "/a/../b": {"get": {}},
                    "/query?x=1": {"get": {}},
                    "/ok": {"get": {}},
                },
            }
        ).encode(),
        "application/json",
    )

    assert document is not None
    assert document.endpoints == (("GET", "/a"), ("POST", "/a"), ("GET", "/ok"))

    assert parse_api_document(b'{"paths": {}}', "application/json") is None
    assert parse_api_document(b"not json", "application/json") is None
    assert parse_api_document(b'["openapi"]', "application/json") is None
    assert parse_api_document(b"\xff\xfe", "application/json") is None
    assert parse_api_document(b"", "application/json") is None


def test_api_document_parser_uses_relative_server_prefix() -> None:
    document = parse_api_document(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "https://other.example.com/base"}, {"url": "/api/v2"}],
                "paths": {"/items": {"get": {}}},
            }
        ).encode(),
        "application/json",
    )

    assert document is not None
    assert document.base_path == "/api/v2"
    assert endpoint_url("https://example.com/openapi.json", document.base_path, "/items") == (
        "https://example.com/api/v2/items"
    )


def test_endpoint_url_rejects_incomplete_document_url() -> None:
    assert endpoint_url("/openapi.json", "", "/items") is None


async def test_api_wordlist_loading(tmp_path: Path) -> None:
    path = _wordlist(
        tmp_path, "openapi.json", "# comment", "bad path", "openapi.json", "docs/api.yml"
    )

    words = await load_api_wordlist(
        include_bundled=False,
        path=path,
        limit=10,
    )

    assert words == ("openapi.json", "docs/api.yml")


def test_api_config_bounds() -> None:
    assert ApiConfig(max_document_bytes=4096).max_document_bytes == 4096
    with pytest.raises(ValueError, match="either"):
        ApiConfig(include_bundled=False)
    with pytest.raises(ValueError, match="max_candidates"):
        ApiConfig(max_candidates=0)
    with pytest.raises(ValueError, match="max_seeds"):
        ApiConfig(max_seeds=0)
    with pytest.raises(ValueError, match="max_endpoints"):
        ApiConfig(max_endpoints=0)
    with pytest.raises(ValueError, match="concurrency"):
        ApiConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        ApiConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        ApiConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_redirects"):
        ApiConfig(max_redirects=6)
    with pytest.raises(ValueError, match="max_body_bytes"):
        ApiConfig(max_body_bytes=1024)
    with pytest.raises(ValueError, match="max_document_bytes"):
        ApiConfig(max_document_bytes=1024)
