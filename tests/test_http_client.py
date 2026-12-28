"""Scope-enforcing HTTP client behaviour against an in-memory transport."""

from __future__ import annotations

from collections.abc import Callable
from types import MappingProxyType

import httpx
import pytest

from reconforge.core.errors import (
    NetworkError,
    RequestTimeout,
    ResponseTooLarge,
    ScopeViolation,
)
from reconforge.models.enums import DenialReason
from reconforge.net.client import HttpResult, build_scoped_client
from tests.support import make_client, make_http_config, make_scope


async def test_get_returns_a_bounded_snapshot() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain; charset=utf-8", "X-Test": "yes"},
            content=b"hello",
        )

    client = make_client(
        handler,
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        result = await client.get("http://93.184.216.34/path")

    assert result.status_code == 200
    assert result.content == b"hello"
    assert result.text == "hello"
    assert result.header("content-type") == "text/plain; charset=utf-8"
    assert result.header("X-TEST") == "yes"
    assert result.redirects == ()
    assert result.elapsed_ms >= 0
    assert isinstance(result.headers, MappingProxyType)


def test_http_result_headers_are_immutable() -> None:
    result = HttpResult(url="https://example.com/", status_code=200, headers={"a": "b"})
    with pytest.raises(TypeError):
        result.headers["a"] = "c"  # type: ignore[index]


def test_http_result_text_handles_unknown_charsets() -> None:
    result = HttpResult(
        url="https://example.com/",
        status_code=200,
        headers={"content-type": "text/plain; charset=not-a-charset"},
        content=b"caf\xe9",
    )
    assert result.text == "caf\ufffd"


async def test_head_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "HEAD"
        return httpx.Response(204)

    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        result = await client.head("http://93.184.216.34/")
    assert result.status_code == 204


async def test_redirects_are_followed_and_revalidated() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "93.184.216.34":
            return httpx.Response(302, headers={"Location": "http://93.184.216.35/next"})
        return httpx.Response(200, content=b"done")

    client = make_client(
        handler,
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        result = await client.get("http://93.184.216.34/start")

    assert result.status_code == 200
    assert result.content == b"done"
    assert result.url == "http://93.184.216.35/next"
    assert result.redirects == ("http://93.184.216.35/next",)


async def test_cross_origin_redirect_drops_sensitive_headers() -> None:
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("authorization")))
        if request.url.host == "93.184.216.34":
            return httpx.Response(302, headers={"Location": "http://93.184.216.35/next"})
        return httpx.Response(200)

    client = make_client(
        handler,
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        await client.get(
            "http://93.184.216.34/start",
            headers={"Authorization": "Bearer test-token", "X-Custom": "kept"},
        )

    assert seen == [("93.184.216.34", "Bearer test-token"), ("93.184.216.35", None)]


async def test_https_downgrade_is_refused() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://93.184.216.34/next"})

    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        with pytest.raises(ScopeViolation) as caught:
            await client.get("https://93.184.216.34/start")

    assert caught.value.reason == DenialReason.UNSAFE_REDIRECT.value
    assert len(calls) == 1


async def test_https_downgrade_can_be_explicitly_allowed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            return httpx.Response(302, headers={"Location": "http://93.184.216.34/next"})
        return httpx.Response(200, content=b"insecure")

    client = make_client(
        handler,
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
        allow_https_downgrade=True,
    )
    async with client:
        result = await client.get("https://93.184.216.34/start")
    assert result.content == b"insecure"


async def test_redirect_to_an_out_of_scope_target_is_denied() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://8.8.8.8/"})

    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        with pytest.raises(ScopeViolation) as caught:
            await client.get("http://93.184.216.34/start")

    assert caught.value.reason == DenialReason.NOT_IN_ALLOWLIST.value


async def test_redirect_limit_is_enforced() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "/loop"})

    client = make_client(
        handler,
        config=make_http_config(max_redirects=1),
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        with pytest.raises(ScopeViolation) as caught:
            await client.get("http://93.184.216.34/loop")

    assert caught.value.reason == DenialReason.REDIRECT_LIMIT.value


async def test_retries_transient_status_codes_for_idempotent_methods() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 3:
            return httpx.Response(503)
        return httpx.Response(200, content=b"ok")

    client = make_client(
        handler,
        config=make_http_config(retries=2),
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        result = await client.get("http://93.184.216.34/")

    assert result.status_code == 200
    assert calls == 3


async def test_non_idempotent_requests_are_not_retried() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503)

    spec = make_scope(
        domains=(),
        ips=("93.184.216.0/24",),
        methods=("GET", "HEAD", "POST"),
    )
    client = make_client(
        handler,
        config=make_http_config(retries=2),
        spec=spec,
    )
    async with client:
        result = await client.request("POST", "http://93.184.216.34/")

    assert result.status_code == 503
    assert calls == 1


async def test_transport_errors_become_network_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        with pytest.raises(NetworkError, match="request failed"):
            await client.get("http://93.184.216.34/")


async def test_timeouts_become_request_timeouts() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        with pytest.raises(RequestTimeout):
            await client.get("http://93.184.216.34/")


async def test_response_size_cap_is_enforced() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"too-large")

    client = make_client(
        handler,
        config=make_http_config(max_response_bytes=4),
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        with pytest.raises(ResponseTooLarge):
            await client.get("http://93.184.216.34/")


async def test_unscoped_methods_and_urls_are_denied_before_transport() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200)

    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        with pytest.raises(ScopeViolation) as method_error:
            await client.request("DELETE", "http://93.184.216.34/")
        with pytest.raises(ScopeViolation) as url_error:
            await client.get("ftp://93.184.216.34/")

    assert method_error.value.reason == DenialReason.METHOD_NOT_ALLOWED.value
    assert url_error.value.reason == DenialReason.INVALID_TARGET.value
    assert calls == []


async def test_negative_redirect_limit_is_rejected() -> None:
    client = make_client(
        lambda request: httpx.Response(200),
        spec=make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    async with client:
        with pytest.raises(ValueError):
            await client.request("GET", "http://93.184.216.34/", max_redirects=-1)


async def test_client_context_manager_closes() -> None:
    client = make_client(lambda request: httpx.Response(200))
    await client.aclose()
    assert client._client.is_closed


async def test_build_scoped_client_wraps_httpx() -> None:
    from reconforge.net.client import ScopedHttpClient
    from tests.support import make_guard

    guard, _ = make_guard(make_scope(domains=(), ips=("93.184.216.0/24",)))
    client = build_scoped_client(make_http_config(user_agent="test-agent"), guard)
    try:
        assert isinstance(client, ScopedHttpClient)
        assert client._client.headers["user-agent"] == "test-agent"
    finally:
        await client.aclose()


async def test_redirects_convert_post_to_get() -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if request.method == "POST":
            return httpx.Response(303, headers={"Location": "/result"})
        return httpx.Response(200, content=b"result")

    spec = make_scope(
        domains=(),
        ips=("93.184.216.0/24",),
        methods=("GET", "HEAD", "POST"),
    )
    client = make_client(handler, spec=spec)
    async with client:
        await client.request("POST", "http://93.184.216.34/submit", content=b"data")

    assert methods == ["POST", "GET"]


@pytest.mark.parametrize(
    ("handler", "expected"),
    [
        (lambda request: httpx.Response(200), 200),
        (lambda request: httpx.Response(404), 404),
    ],
)
async def test_status_codes_are_preserved(
    handler: Callable[[httpx.Request], httpx.Response], expected: int
) -> None:
    client = make_client(handler, spec=make_scope(domains=(), ips=("93.184.216.0/24",)))
    async with client:
        result = await client.get("http://93.184.216.34/")
    assert result.status_code == expected


async def test_hostname_requests_are_pinned_to_a_validated_address() -> None:
    seen: list[tuple[str, str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (
                request.url.host,
                request.headers.get("host"),
                request.extensions.get("sni_hostname"),
            )
        )
        return httpx.Response(200, content=b"ok")

    from reconforge.net.client import ScopedHttpClient
    from reconforge.scope.guard import ScopeGuard
    from tests.support import FakeResolver

    resolver = FakeResolver({"example.com": ["93.184.216.34"]})
    guard = ScopeGuard(make_scope(domains=("example.com",), ports=(443,)), resolver)
    client = ScopedHttpClient(
        httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False),
        guard,
        make_http_config(),
    )
    async with client:
        result = await client.get("https://example.com/path")

    assert result.url == "https://example.com/path"
    assert seen == [("93.184.216.34", "example.com", "example.com")]
    assert resolver.calls == ["example.com"]


async def test_redirects_are_pinned_and_revalidated_per_hop() -> None:
    seen: list[tuple[str, str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (
                request.url.host,
                request.headers.get("host"),
                request.extensions.get("sni_hostname"),
            )
        )
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "https://other.example.com/next"})
        return httpx.Response(200, content=b"done")

    client = make_client(
        handler,
        spec=make_scope(domains=("example.com",), ports=(443,)),
        records={"example.com": ["93.184.216.34"], "other.example.com": ["93.184.216.35"]},
    )
    async with client:
        result = await client.get("https://example.com/start")

    assert result.url == "https://other.example.com/next"
    assert result.redirects == ("https://other.example.com/next",)
    assert seen == [
        ("93.184.216.34", "example.com", "example.com"),
        ("93.184.216.35", "other.example.com", "other.example.com"),
    ]


async def test_pinned_hostname_preserves_non_default_port_in_host_header() -> None:
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("host")))
        return httpx.Response(200)

    client = make_client(
        handler,
        spec=make_scope(domains=("example.com",), ports=(8443,)),
        records={"example.com": ["93.184.216.34"]},
    )
    async with client:
        await client.get("https://example.com:8443/")

    assert seen == [("https://93.184.216.34:8443/", "example.com:8443")]


async def test_cross_origin_redirect_recomputes_host_header() -> None:
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("host")))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "https://other.example.com/next"})
        return httpx.Response(200)

    client = make_client(
        handler,
        spec=make_scope(domains=("example.com",), ports=(443,)),
        records={"example.com": ["93.184.216.34"], "other.example.com": ["93.184.216.35"]},
    )
    async with client:
        await client.get("https://example.com/start", headers={"Host": "custom.example"})

    assert seen == [
        ("93.184.216.34", "custom.example"),
        ("93.184.216.35", "other.example.com"),
    ]


async def test_pinned_request_connects_to_address_with_logical_host() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers["host"]))
        return httpx.Response(200, content=b"virtual host")

    client = make_client(
        handler,
        spec=make_scope(domains=("example.com",)),
        records={"example.com": ["93.184.216.34"]},
    )
    async with client:
        result = await client.request(
            "GET",
            "http://example.com/",
            headers={"Host": "example.com"},
            address="93.184.216.34",
        )

    assert result.url == "http://example.com/"
    assert result.content == b"virtual host"
    assert seen == [("93.184.216.34", "example.com")]


async def test_pinned_request_sets_tls_sni_to_the_logical_host() -> None:
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions.get("sni_hostname"))
        return httpx.Response(200, content=b"ok")

    client = make_client(
        handler,
        spec=make_scope(domains=("example.com",)),
        records={"example.com": ["93.184.216.34"]},
    )
    async with client:
        await client.request(
            "GET",
            "https://example.com/",
            headers={"Host": "example.com"},
            address="93.184.216.34",
        )

    assert seen == ["example.com"]


async def test_pinned_request_rejects_an_unresolved_address() -> None:
    client = make_client(
        lambda request: httpx.Response(200),
        spec=make_scope(domains=("example.com",)),
        records={"example.com": ["93.184.216.34"]},
    )
    async with client:
        with pytest.raises(ScopeViolation) as caught:
            await client.request(
                "GET",
                "http://example.com/",
                headers={"Host": "example.com"},
                address="93.184.216.99",
            )

    assert caught.value.reason == DenialReason.NOT_IN_ALLOWLIST.value


async def test_pinned_requests_reject_redirects() -> None:
    client = make_client(
        lambda request: httpx.Response(302, headers={"Location": "/next"}),
        spec=make_scope(domains=("example.com",)),
        records={"example.com": ["93.184.216.34"]},
    )
    async with client:
        with pytest.raises(ValueError, match="pinned"):
            await client.request(
                "GET",
                "http://example.com/",
                headers={"Host": "example.com"},
                max_redirects=1,
                address="93.184.216.34",
            )


async def test_pinned_request_returns_a_redirect_without_following() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        return httpx.Response(302, headers={"Location": "/next"})

    client = make_client(
        handler,
        spec=make_scope(domains=("example.com",)),
        records={"example.com": ["93.184.216.34"]},
    )
    async with client:
        result = await client.request(
            "GET",
            "http://example.com/",
            headers={"Host": "example.com"},
            address="93.184.216.34",
        )

    assert result.status_code == 302
    assert result.redirects == ()
    assert result.url == "http://example.com/"
    assert calls == ["93.184.216.34"]
