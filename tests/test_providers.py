"""Provider transports, caches, and response parsers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from reconforge.core.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderRateLimited,
    ProviderUnauthorized,
)
from reconforge.providers.base import JsonProvider
from reconforge.providers.cache import MemoryProviderCache
from reconforge.providers.crtsh import CrtshProvider
from reconforge.providers.http import ProviderHttpClient, build_provider_client
from reconforge.providers.ipwhois import IpWhoisProvider
from reconforge.providers.rdap import RdapProvider, _service_base
from reconforge.providers.runtime import ProviderRuntime
from reconforge.providers.wayback import WaybackProvider

FIXTURES = Path(__file__).parent / "fixtures" / "passive"


def _fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _client(handler, *, max_bytes: int = 1024 * 1024) -> ProviderHttpClient:
    return ProviderHttpClient(
        httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        max_response_bytes=max_bytes,
    )


def _runtime(handler) -> ProviderRuntime:
    return ProviderRuntime(
        http=_client(handler),
        cache=MemoryProviderCache(),
        settings={},
    )


async def test_provider_returns_parsed_json() -> None:
    client = _client(lambda request: httpx.Response(200, json={"ok": True}))
    assert await client.get_json(
        "https://crt.sh/?q=example.com",
        allowed_hosts={"crt.sh"},
        timeout_s=1.0,
    ) == {"ok": True}


async def test_provider_rejects_plain_http_and_foreign_hosts() -> None:
    client = _client(lambda request: httpx.Response(200))
    with pytest.raises(ProviderError, match="must use HTTPS"):
        await client.get_json("http://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)
    with pytest.raises(ProviderError, match="not allowlisted"):
        await client.get_json("https://attacker.test/", allowed_hosts={"crt.sh"}, timeout_s=1.0)
    with pytest.raises(ProviderError, match="must not contain credentials"):
        await client.get_json("https://user:pass@crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)


@pytest.mark.parametrize(
    ("status", "error", "message"),
    [
        (429, ProviderRateLimited, "rate limit"),
        (401, ProviderUnauthorized, "refused"),
        (403, ProviderUnauthorized, "refused"),
        (500, ProviderError, "HTTP 500"),
    ],
)
async def test_provider_maps_http_status(status, error, message) -> None:
    client = _client(lambda request: httpx.Response(status))
    with pytest.raises(error, match=message):
        await client.get_json("https://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)


async def test_provider_refuses_redirects() -> None:
    client = _client(
        lambda request: httpx.Response(302, headers={"location": "https://attacker.test/"})
    )
    with pytest.raises(ProviderError, match="unexpected redirect"):
        await client.get_json("https://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)


async def test_provider_rejects_invalid_json() -> None:
    client = _client(lambda request: httpx.Response(200, content=b"not json"))
    with pytest.raises(ProviderMalformedResponse, match="invalid JSON"):
        await client.get_json("https://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)


async def test_provider_enforces_the_response_size_cap() -> None:
    client = _client(lambda request: httpx.Response(200, content=b"x" * 64), max_bytes=16)
    with pytest.raises(ProviderError, match="exceeds"):
        await client.get_bytes("https://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)


async def test_provider_probe_returns_4xx_without_raising() -> None:
    client = _client(
        lambda request: httpx.Response(
            403,
            headers={"content-type": "application/xml"},
            content=b"<Error><Code>AccessDenied</Code></Error>",
        )
    )
    probe = await client.probe_url(
        "https://bucket.s3.amazonaws.com/",
        allowed_hosts={"bucket.s3.amazonaws.com"},
        timeout_s=1.0,
    )
    assert probe.status_code == 403
    assert b"AccessDenied" in probe.body


async def test_provider_probe_truncates_the_body() -> None:
    client = _client(lambda request: httpx.Response(200, content=b"x" * 64))
    probe = await client.probe_url(
        "https://crt.sh/",
        allowed_hosts={"crt.sh"},
        timeout_s=1.0,
        max_bytes=16,
    )
    assert probe.status_code == 200
    assert probe.body == b"x" * 16


async def test_provider_probe_refuses_redirects_and_foreign_hosts() -> None:
    client = _client(
        lambda request: httpx.Response(302, headers={"location": "https://attacker.test/"})
    )
    with pytest.raises(ProviderError, match="unexpected redirect"):
        await client.probe_url("https://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)
    with pytest.raises(ProviderError, match="not allowlisted"):
        await client.probe_url("https://attacker.test/", allowed_hosts={"crt.sh"}, timeout_s=1.0)


async def test_provider_uses_the_shared_rate_limiter() -> None:
    seen: list[str] = []

    class Limiter:
        async def acquire(self, host: str) -> None:
            seen.append(host)

    client = ProviderHttpClient(
        httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))
        ),
        limiter=Limiter(),  # type: ignore[arg-type]
    )
    await client.get_json("https://crt.sh/", allowed_hosts={"crt.sh"}, timeout_s=1.0)
    assert seen == ["crt.sh"]


async def test_build_provider_client_has_no_network_side_effects() -> None:
    from reconforge.config.schema import HttpConfig

    client = build_provider_client(HttpConfig())
    await client.aclose()


class CountingProvider(JsonProvider):
    name = "counter"
    ttl_s = 60.0
    allowed_hosts = frozenset({"crt.sh"})


async def test_json_provider_caches_responses() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={"value": 1})

    provider = CountingProvider(_runtime(handler))

    first = await provider.fetch_json("https://crt.sh/?q=example.com")
    second = await provider.fetch_json("https://crt.sh/?q=example.com")

    assert first == second == {"value": 1}
    assert len(calls) == 1


async def test_json_provider_honours_the_enabled_flag() -> None:
    from reconforge.config.schema import ProviderConfig

    provider = CountingProvider(
        ProviderRuntime(
            http=_client(lambda request: httpx.Response(200, json={})),
            cache=MemoryProviderCache(),
            settings={"counter": ProviderConfig(enabled=False)},
        )
    )
    with pytest.raises(ProviderError, match="disabled"):
        await provider.fetch_json("https://crt.sh/")


async def test_crtsh_parser_merges_and_limits_entries() -> None:
    payload = _fixture("crtsh.json")
    provider = CrtshProvider(_runtime(lambda request: httpx.Response(200, json=payload)))

    entries = await provider.search("example.com", max_entries=2)
    assert len(entries) == 2
    assert entries[0].common_name == "www.example.com"
    assert "*.api.example.com" in entries[0].names
    assert entries[0].issuer.startswith("C=US")

    all_entries = await provider.search("example.com", max_entries=10)
    names = {name for entry in all_entries for name in entry.names}
    assert {"example.com", "mail.example.com", "unrelated.example.net"} <= names


async def test_crtsh_rejects_non_list_responses() -> None:
    provider = CrtshProvider(_runtime(lambda request: httpx.Response(200, json={"error": "nope"})))
    with pytest.raises(ProviderMalformedResponse, match="non-list"):
        await provider.search("example.com")


class FakeWaybackProvider(WaybackProvider):
    def __init__(self, runtime: ProviderRuntime, pages: list[Any]) -> None:
        super().__init__(runtime)
        self.pages = list(pages)
        self.urls: list[str] = []

    async def fetch_json(self, url: str, **kwargs: object) -> object:
        self.urls.append(url)
        return self.pages.pop(0)


async def test_wayback_follows_resume_keys_and_deduplicates() -> None:
    provider = FakeWaybackProvider(
        _runtime(lambda request: httpx.Response(200)),
        [_fixture("wayback_page1.json"), _fixture("wayback_page2.json")],
    )

    entries = await provider.search("example.com", page_size=100, max_pages=5)

    assert len(entries) == 5
    assert {entry.url for entry in entries} == {
        "http://example.com/",
        "https://www.example.com/login?next=%2Fhome",
        "https://www.example.com/.env",
        "https://api.example.com/v1/users?id=1",
        "https://cdn.example.net/app.js",
    }
    assert len(provider.urls) == 2
    assert "resumeKey=resume-page-2" in provider.urls[1]
    assert entries[0].timestamp == "20200101000000"


async def test_wayback_stops_at_the_url_cap() -> None:
    provider = FakeWaybackProvider(
        _runtime(lambda request: httpx.Response(200)),
        [_fixture("wayback_page1.json")],
    )
    entries = await provider.search("example.com", max_urls=2)
    assert len(entries) == 2
    assert len(provider.urls) == 1


async def test_wayback_rejects_malformed_payloads() -> None:
    provider = FakeWaybackProvider(
        _runtime(lambda request: httpx.Response(200)),
        [{"not": "a list"}],
    )
    with pytest.raises(ProviderMalformedResponse, match="non-list"):
        await provider.search("example.com")


def test_rdap_bootstrap_selects_the_most_specific_tld() -> None:
    bootstrap = _fixture("rdap_bootstrap.json")
    assert _service_base(bootstrap, "example.com") == "https://rdap.example-registry.test/"
    assert (
        _service_base(bootstrap, "delegation.example.net") == "https://rdap.example-registry.test/"
    )
    assert _service_base(bootstrap, "example.org") == "https://rdap.example-registry.test/org/"


def test_rdap_bootstrap_rejects_unknown_or_malformed_services() -> None:
    bootstrap = _fixture("rdap_bootstrap.json")
    with pytest.raises(ProviderError, match="no HTTPS RDAP service"):
        _service_base(bootstrap, "example.zz")
    with pytest.raises(ProviderMalformedResponse, match=r"non-object|not an object"):
        _service_base([], "example.com")
    with pytest.raises(ProviderMalformedResponse, match="no service list"):
        _service_base({"services": "nope"}, "example.com")


class FakeRdapProvider(RdapProvider):
    def __init__(self, runtime: ProviderRuntime, payload: object) -> None:
        super().__init__(runtime)
        self.payload = payload
        self.urls: list[str] = []

    async def fetch_json(self, url: str, **kwargs: object) -> object:
        self.urls.append(url)
        if url == "https://data.iana.org/rdap/dns.json":
            return _fixture("rdap_bootstrap.json")
        return self.payload


async def test_rdap_lookup_reduces_registration_data() -> None:
    provider = FakeRdapProvider(
        _runtime(lambda request: httpx.Response(200)),
        _fixture("rdap_domain.json"),
    )

    summary = await provider.lookup("example.com")

    assert summary.handle == "EXAMPLE.COM"
    assert summary.registrar == "Example Registrar, Inc."
    assert summary.nameservers == ("ns1.example.com", "ns2.example.com")
    assert summary.statuses == ("client transfer prohibited",)
    assert summary.events["registration"].startswith("1995")
    assert summary.dnssec_signed is True
    assert provider.urls[-1].endswith("/domain/example.com")


async def test_rdap_lookup_rejects_non_object_responses() -> None:
    provider = FakeRdapProvider(
        _runtime(lambda request: httpx.Response(200)),
        ["not", "an", "object"],
    )
    with pytest.raises(ProviderMalformedResponse, match="non-object"):
        await provider.lookup("example.com")


async def test_ipwhois_lookup_parses_geolocation_and_connection_data() -> None:
    payload = _fixture("ipwhois_8_8_8_8.json")
    provider = IpWhoisProvider(_runtime(lambda request: httpx.Response(200, json=payload)))

    summary = await provider.lookup("8.8.8.8")

    assert summary.ip == "8.8.8.8"
    assert summary.country_code == "US"
    assert summary.city == "San Jose"
    assert summary.latitude == pytest.approx(37.3393939)
    assert summary.asn == "AS15169"
    assert summary.organisation == "Google LLC"
    assert summary.domain == "google.com"


async def test_ipwhois_lookup_reports_a_failed_lookup() -> None:
    provider = IpWhoisProvider(
        _runtime(
            lambda request: httpx.Response(
                200,
                json={"ip": "10.0.0.1", "success": False, "message": "Reserved range"},
            )
        )
    )
    with pytest.raises(ProviderError, match="lookup failed"):
        await provider.lookup("10.0.0.1")


async def test_ipwhois_lookup_rejects_unexpected_shapes() -> None:
    no_flag = IpWhoisProvider(_runtime(lambda request: httpx.Response(200, json={"ip": "8.8.8.8"})))
    with pytest.raises(ProviderMalformedResponse, match="success flag"):
        await no_flag.lookup("8.8.8.8")

    non_object = IpWhoisProvider(_runtime(lambda request: httpx.Response(200, json=[])))
    with pytest.raises(ProviderMalformedResponse, match="non-object"):
        await non_object.lookup("8.8.8.8")
