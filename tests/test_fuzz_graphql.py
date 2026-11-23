"""GraphQL discovery: detection, calibration, and opt-in introspection."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ScopeViolation
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.fuzz._shared import load_graphql_wordlist
from reconforge.modules.fuzz.graphql import (
    FuzzGraphqlModule,
    GraphqlConfig,
    parse_graphql_response,
    parse_introspection_response,
)
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope

Response = tuple[int, bytes, str]


class FakeGraphqlHttp:
    """Serves detection, baseline, and introspection responses on request bodies."""

    def __init__(
        self,
        routes: dict[str, Response] | None = None,
        *,
        default: Response = (404, b"not found", "text/html"),
        introspection_routes: dict[str, Response] | None = None,
        introspection_default: Response = (
            400,
            b'{"errors":[{"message":"GraphQL introspection is disabled"}]}',
            "application/json",
        ),
        fail_urls: frozenset[str] = frozenset(),
        fail_all: bool = False,
        fail_baselines: bool = False,
        baseline_bodies: tuple[bytes, ...] = (),
    ) -> None:
        self.routes = routes or {}
        self.default = default
        self.introspection_routes = introspection_routes or {}
        self.introspection_default = introspection_default
        self.fail_urls = fail_urls
        self.fail_all = fail_all
        self.fail_baselines = fail_baselines
        self.baseline_bodies = baseline_bodies
        self.calls: list[tuple[str, str, bytes, str, int | None]] = []
        self._baseline_index = 0

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        max_redirects: int | None = None,
        address: str | None = None,
    ) -> HttpResult:
        body = content or b""
        content_type = (headers or {}).get("content-type", "")
        self.calls.append((method, url, body, content_type, max_redirects))
        if (
            self.fail_all
            or url in self.fail_urls
            or (self.fail_baselines and "reconforge-baseline-" in url)
        ):
            raise NetworkError("simulated failure")
        if "reconforge-baseline-" in url and self.baseline_bodies:
            body = self.baseline_bodies[self._baseline_index % len(self.baseline_bodies)]
            self._baseline_index += 1
            return self._result(url, 200, body, "text/html")
        if b"__schema" in body:
            return self._result(
                url, *self.introspection_routes.get(url, self.introspection_default)
            )
        return self._result(url, *self.routes.get(url, self.default))

    @staticmethod
    def _result(url: str, status_code: int, body: bytes, content_type: str) -> HttpResult:
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": content_type},
            content=body,
        )

    def bodies(self) -> list[bytes]:
        return [call[2] for call in self.calls]


def _context(
    http: FakeGraphqlHttp,
    *,
    target: str = "example.com",
    methods: tuple[str, ...] = ("GET", "POST"),
    known_assets: tuple[Asset, ...] = (),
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
        logger=logging.getLogger("test.fuzz.graphql"),
        target=target,
        known_assets=known_assets,
    )


def _wordlist(tmp_path: Path, *words: str) -> str:
    path = tmp_path / "graphql.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(path)


def _config(tmp_path: Path, *words: str, **overrides: object) -> GraphqlConfig:
    values: dict[str, object] = {
        "wordlist": _wordlist(tmp_path, *words),
        "include_bundled": False,
        "max_candidates": 10,
        "max_seeds": 1,
        "max_introspections": 5,
        "concurrency": 2,
        "baseline_samples": 2,
        "max_body_bytes": 4096,
        "max_document_bytes": 8192,
        "max_types": 20,
    }
    values.update(overrides)
    return GraphqlConfig(**values)  # type: ignore[arg-type]


def _typename(value: str = "Query") -> bytes:
    return json.dumps({"data": {"__typename": value}}).encode()


SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": None,
            "types": [
                {"name": "Query", "kind": "OBJECT"},
                {"name": "User", "kind": "OBJECT"},
                {"name": "String", "kind": "SCALAR"},
            ],
            "directives": [{"name": "include"}, {"name": "skip"}],
        }
    }
}


async def test_graphql_detection_records_a_typename_endpoint(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {"https://example.com/graphql": (200, _typename(), "application/json")},
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", "missing"),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets] == ["POST https://example.com/graphql"]
    asset = result.assets[0]
    assert asset.kind is AssetKind.ENDPOINT
    assert asset.attributes["source"] == "fuzz.graphql"
    assert asset.attributes["method"] == "POST"
    assert asset.attributes["graphql"] is True
    assert asset.attributes["detection"] == "typename"
    assert asset.attributes["typename"] == "Query"
    assert asset.attributes["introspection"] == "not_requested"
    assert result.metrics["detected"] == 1
    assert result.metrics["requests"] == 2
    assert result.metrics["not_found"] == 1
    assert result.metrics["baseline_requests"] == 2
    assert result.findings[0].severity.value == "info"
    assert result.findings[0].confidence.value == "high"

    assert all(call[0] == "POST" for call in http.calls)
    assert all(call[3] == "application/json" for call in http.calls)
    assert all(call[4] == 0 for call in http.calls)
    assert all(b"__typename" in body for body in http.bodies())
    assert all(b"__schema" not in body for body in http.bodies())


async def test_graphql_detection_accepts_structured_error_responses(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {
            "https://example.com/graphql": (
                400,
                json.dumps(
                    {
                        "errors": [
                            {
                                "message": 'Cannot query field "__typename" on type "Query".',
                                "locations": [{"line": 1, "column": 3}],
                            }
                        ]
                    }
                ).encode(),
                "application/json",
            )
        },
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets[0].attributes["detection"] == "errors"
    assert result.assets[0].attributes["typename"] == ""


async def test_graphql_detection_rejects_unrelated_json(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {"https://example.com/graphql": (200, b'{"status":"ok"}', "application/json")},
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.findings == ()
    assert result.metrics["detected"] == 0
    assert result.metrics["invalid"] == 1


async def test_graphql_detection_filters_a_catch_all_json_page(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        default=(200, _typename(), "application/json"),
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", "missing"),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.metrics["detected"] == 0
    assert result.metrics["soft_404"] == 2


async def test_graphql_introspection_is_opt_in(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {"https://example.com/graphql": (200, _typename(), "application/json")},
        introspection_routes={
            "https://example.com/graphql": (200, json.dumps(SCHEMA).encode(), "application/json")
        },
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", introspect=False),
    )

    assert result.status is ModuleStatus.OK
    assert result.metrics["introspection_requests"] == 0
    assert all(b"__schema" not in body for body in http.bodies())


async def test_graphql_introspection_records_the_schema_shape(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {"https://example.com/graphql": (200, _typename(), "application/json")},
        introspection_routes={
            "https://example.com/graphql": (200, json.dumps(SCHEMA).encode(), "application/json")
        },
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", introspect=True),
    )

    assert result.status is ModuleStatus.OK
    asset = result.assets[0]
    assert asset.attributes["introspection"] == "enabled"
    assert asset.attributes["introspection_query_type"] == "Query"
    assert asset.attributes["introspection_mutation_type"] == "Mutation"
    assert asset.attributes["introspection_subscription_type"] is None
    assert asset.attributes["introspection_types"] == 3
    assert asset.attributes["introspection_directives"] == 2
    assert asset.attributes["introspection_type_names"] == ["Query", "User", "String"]
    assert result.metrics["introspected"] == 1
    assert result.metrics["introspection_requests"] == 1
    assert any(b"__schema" in body for body in http.bodies())
    assert all(b"mutation {" not in body.lower() for body in http.bodies())


async def test_graphql_introspection_disabled_by_the_server(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {"https://example.com/graphql": (200, _typename(), "application/json")},
        introspection_routes={
            "https://example.com/graphql": (
                400,
                b'{"errors":[{"message":"GraphQL introspection is disabled"}]}',
                "application/json",
            )
        },
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", introspect=True),
    )

    asset = result.assets[0]
    assert asset.attributes["introspection"] == "disabled"
    assert "disabled" in str(asset.attributes["introspection_reason"])
    assert result.metrics["introspection_disabled"] == 1


async def test_graphql_introspection_rejects_an_unrelated_document(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        {"https://example.com/graphql": (200, _typename(), "application/json")},
        introspection_routes={
            "https://example.com/graphql": (200, b'{"data":{"viewer":null}}', "application/json")
        },
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", introspect=True),
    )

    assert result.assets[0].attributes["introspection"] == "invalid"
    assert result.metrics["introspection_invalid"] == 1


async def test_graphql_discovery_requires_post(tmp_path: Path) -> None:
    result = await FuzzGraphqlModule().run(
        _context(FakeGraphqlHttp(), methods=("GET", "HEAD")),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "POST" in (result.notes[0] if result.notes else "")


async def test_graphql_discovery_skips_an_unstable_baseline(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        baseline_bodies=(b"<html>one</html>", b"<html>a completely different page</html>"),
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_graphql_discovery_skips_when_no_baseline_succeeds(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(fail_baselines=True)

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_graphql_discovery_reports_scope_errors_as_partial(tmp_path: Path) -> None:
    class BlockingHttp(FakeGraphqlHttp):
        async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
            raise ScopeViolation("blocked by test scope", target=url)

    result = await FuzzGraphqlModule().run(
        _context(BlockingHttp()),  # type: ignore[arg-type]
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert result.assets == ()


async def test_graphql_discovery_counts_failed_candidate_requests(tmp_path: Path) -> None:
    http = FakeGraphqlHttp(
        fail_urls=frozenset({"https://example.com/graphql"}),
    )

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.metrics["failed"] == 1


async def test_graphql_discovery_stops_at_the_candidate_limit(tmp_path: Path) -> None:
    http = FakeGraphqlHttp()

    result = await FuzzGraphqlModule().run(
        _context(http),
        _config(tmp_path, "graphql", "api", "query", max_candidates=1, max_seeds=2),
    )

    assert result.metrics["candidates"] == 1
    assert result.metrics["truncated"] == 1.0
    assert any("configured limit" in note for note in result.notes)


async def test_graphql_discovery_uses_earlier_url_assets_as_seeds(tmp_path: Path) -> None:
    known = (Asset.create(AssetKind.URL, "https://example.com/api/app"),)
    http = FakeGraphqlHttp(
        {"https://example.com/api/graphql": (200, _typename(), "application/json")},
    )

    result = await FuzzGraphqlModule().run(
        _context(http, known_assets=known),
        _config(tmp_path, "graphql"),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets] == ["POST https://example.com/api/graphql"]
    assert any(
        url.startswith("https://example.com/api/reconforge-baseline-")
        for _, url, _, _, _ in http.calls
    )


async def test_graphql_wordlist_deduplicates_and_limits(tmp_path: Path) -> None:
    path = tmp_path / "words.txt"
    path.write_text("/graphql\ngraphql\napi/graphql\n# comment\n../bad\n", encoding="utf-8")

    words = await load_graphql_wordlist(
        include_bundled=False,
        path=str(path),
        limit=5,
    )
    limited = await load_graphql_wordlist(
        include_bundled=False,
        path=str(path),
        limit=1,
    )

    assert words == ("graphql", "api/graphql")
    assert limited == ("graphql",)


def test_graphql_config_bounds() -> None:
    assert GraphqlConfig().introspect is False
    assert GraphqlConfig().max_candidates == 50

    with pytest.raises(ValueError, match="either"):
        GraphqlConfig(include_bundled=False)
    with pytest.raises(ValueError, match="introspect"):
        GraphqlConfig(introspect="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_candidates"):
        GraphqlConfig(max_candidates=0)
    with pytest.raises(ValueError, match="max_seeds"):
        GraphqlConfig(max_seeds=0)
    with pytest.raises(ValueError, match="max_introspections"):
        GraphqlConfig(max_introspections=0)
    with pytest.raises(ValueError, match="concurrency"):
        GraphqlConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        GraphqlConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        GraphqlConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_types"):
        GraphqlConfig(max_types=0)
    with pytest.raises(ValueError, match="max_redirects"):
        GraphqlConfig(max_redirects=4)
    with pytest.raises(ValueError, match="max_body_bytes"):
        GraphqlConfig(max_body_bytes=1024)
    with pytest.raises(ValueError, match="max_document_bytes"):
        GraphqlConfig(max_document_bytes=1024)


def test_parse_graphql_response_accepts_typename_and_graphql_errors() -> None:
    assert parse_graphql_response(_typename("Mutation"), "application/json") == (
        "Mutation",
        "typename",
    )
    assert parse_graphql_response(
        b'{"errors":[{"message":"boom","path":["users"]}]}',
        "application/json",
    ) == ("", "errors")
    assert parse_graphql_response(
        b'{"data":{"viewer":null}}',
        "application/graphql-response+json",
    ) == ("", "media_type")


def test_parse_graphql_response_rejects_other_documents() -> None:
    assert parse_graphql_response(b'{"ok":true}', "application/json") is None
    assert parse_graphql_response(b"not json", "text/html") is None
    assert parse_graphql_response(b"", "application/json") is None
    assert parse_graphql_response(b'["data"]', "application/json") is None


def test_parse_introspection_response_bounds_type_names() -> None:
    result = parse_introspection_response(
        json.dumps(SCHEMA).encode(),
        "application/json",
        max_types=1,
    )

    assert result.state == "enabled"
    assert result.type_count == 3
    assert result.type_names == ()
    assert result.types_truncated is True
    assert result.query_type == "Query"
    assert result.mutation_type == "Mutation"


def test_parse_introspection_response_requires_a_schema() -> None:
    result = parse_introspection_response(b'{"data":{"viewer":null}}', "application/json")

    assert result.state == "invalid"
    assert result.reason
