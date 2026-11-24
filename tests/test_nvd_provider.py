"""NVD provider parsing, pacing, credentials, and cache separation."""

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
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.nvd import (
    CveCpeMatch,
    NvdProvider,
    match_quality,
    parse_cpe,
    parse_nvd_response,
    valid_cpe_query,
    version_in_range,
    versions_equal,
)
from reconforge.providers.runtime import ProviderRuntime

FIXTURES = Path(__file__).parent / "fixtures" / "vuln"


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


class FakeClock:
    """Monotonic clock whose sleep advances time instead of waiting."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        self.now += delay


def test_nvd_parser_keeps_bounded_english_metadata() -> None:
    result = parse_nvd_response(_fixture("nvd_cve.json"), max_results=10)

    assert result.total_results == 1
    record = result.cves[0]
    assert record.cve_id == "CVE-2021-44228"
    assert record.description is not None
    assert record.description.startswith("Apache Log4j2 JNDI")
    assert record.vuln_status == "Analyzed"
    assert record.cvss_version == "3.1"
    assert record.cvss_score == 10.0
    assert record.cvss_severity == "CRITICAL"
    assert record.cvss_vector == "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert record.cwe_ids == ("CWE-502", "CWE-400")
    assert record.rejected is False
    assert record.cisa_kev is True
    assert record.cisa_exploit_add == "2021-12-10"
    assert record.cisa_vulnerability_name is not None


def test_nvd_parser_drops_unsafe_references_and_non_vulnerable_cpes() -> None:
    record = parse_nvd_response(_fixture("nvd_cve.json"), max_results=10).cves[0]

    assert [reference.url for reference in record.references] == [
        "https://logging.apache.org/log4j/2.x/security.html",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
    ]
    assert len(record.cpe_matches) == 1
    match = record.cpe_matches[0]
    assert match.vendor == "apache"
    assert match.product == "log4j"
    assert match.version == "2.0"
    assert match.version_end_including == "2.15.0"


def test_nvd_parser_reads_ranges_and_falls_back_to_cvss_v2() -> None:
    result = parse_nvd_response(_fixture("nvd_search.json"), max_results=10)
    records = {record.cve_id: record for record in result.cves}

    assert result.total_results == 6
    assert set(records) == {
        "CVE-2021-41773",
        "CVE-2021-42013",
        "CVE-2021-41524",
        "CVE-2021-99999",
        "CVE-2021-00000",
        "CVE-2021-77777",
    }
    ranged = records["CVE-2021-42013"]
    assert ranged.cpe_matches[0].version == "*"
    assert ranged.cpe_matches[0].version_start_including == "2.4.49"
    assert ranged.cpe_matches[0].version_end_excluding == "2.4.50"
    fallback = records["CVE-2021-41524"]
    assert fallback.cvss_version == "2.0"
    assert fallback.cvss_score == 5.0
    assert fallback.cvss_severity == "MEDIUM"
    assert records["CVE-2021-00000"].cpe_matches == ()
    assert records["CVE-2021-77777"].rejected is True


@pytest.mark.parametrize(
    "payload",
    [[], {"vulnerabilities": "not-a-list"}],
)
def test_nvd_parser_rejects_malformed_payloads(payload: object) -> None:
    with pytest.raises(ProviderMalformedResponse):
        parse_nvd_response(payload, max_results=1)


def test_nvd_parser_accepts_an_empty_result_set() -> None:
    result = parse_nvd_response({"vulnerabilities": []}, max_results=1)
    assert result.cves == ()
    assert result.total_results == 0


@pytest.mark.parametrize("max_results", [0, 201])
def test_nvd_parser_rejects_an_out_of_range_cap(max_results: int) -> None:
    with pytest.raises(ValueError, match="max_results"):
        parse_nvd_response({"vulnerabilities": []}, max_results=max_results)


@pytest.mark.parametrize(
    ("cpe", "expected"),
    [
        ("cpe:2.3:a:apache:http_server:2.4.49", ("a", "apache", "http_server", "2.4.49")),
        ("cpe:2.3:a:apache:http_server", ("a", "apache", "http_server", "*")),
        (
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            ("a", "apache", "http_server", "2.4.49"),
        ),
        ("cpe:2.3:o:linux:linux_kernel:6.1", ("o", "linux", "linux_kernel", "6.1")),
    ],
)
def test_parse_cpe_accepts_prefixes_and_full_strings(
    cpe: str,
    expected: tuple[str, str, str, str],
) -> None:
    assert parse_cpe(cpe) == expected
    assert valid_cpe_query(cpe) is True


@pytest.mark.parametrize(
    "cpe",
    [
        "",
        "apache:http_server",
        "cpe:2.3:a:*:http_server",
        "cpe:2.3:a:apache",
        "cpe:2.3:x:apache:http_server",
        "cpe:2.3:a:apache:http server",
    ],
)
def test_parse_cpe_rejects_invalid_prefixes(cpe: str) -> None:
    assert parse_cpe(cpe) is None
    assert valid_cpe_query(cpe) is False


def test_match_quality_classifies_exact_range_product_and_mismatch() -> None:
    exact = CveCpeMatch(
        criteria="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        vendor="apache",
        product="http_server",
        version="2.4.49",
    )
    ranged = CveCpeMatch(
        criteria="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        vendor="apache",
        product="http_server",
        version="*",
        version_start_including="2.4.49",
        version_end_excluding="2.4.50",
    )
    all_versions = CveCpeMatch(
        criteria="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        vendor="apache",
        product="http_server",
        version="*",
    )

    assert match_quality(exact, vendor="apache", product="http_server", version="2.4.49") == "exact"
    assert match_quality(exact, vendor="apache", product="http_server", version="2.4.50") is None
    assert (
        match_quality(ranged, vendor="apache", product="http_server", version="2.4.49") == "range"
    )
    assert match_quality(ranged, vendor="apache", product="http_server", version="2.4.50") is None
    assert (
        match_quality(all_versions, vendor="apache", product="http_server", version="2.4.49")
        == "product"
    )
    assert match_quality(exact, vendor="apache", product="http_server", version=None) == "product"
    assert match_quality(exact, vendor="apache", product="tomcat", version="2.4.49") is None


def test_version_comparison_is_numeric_and_conservative() -> None:
    assert versions_equal("2.4.49", "2.4.49.0") is True
    assert versions_equal("2.4.9", "2.4.10") is False
    assert versions_equal("v1.0", "v1.0") is True
    match = CveCpeMatch(
        criteria="cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
        vendor="vendor",
        product="product",
        version="*",
        version_start_including="2.0",
        version_start_excluding="2.0.1",
        version_end_including="2.9",
        version_end_excluding="2.9.1",
    )
    assert version_in_range("2.0", match) is False
    assert version_in_range("2.0.1", match) is False
    assert version_in_range("2.5", match) is True
    assert version_in_range("2.9", match) is True
    assert version_in_range("2.9.1", match) is False
    assert version_in_range("unknown", match) is False


async def test_nvd_provider_sends_a_bounded_cached_lookup() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_fixture("nvd_cve.json"))

    clock = FakeClock()
    provider = NvdProvider(_runtime(handler), clock=clock, sleep=clock.sleep)
    record = await provider.lookup_cve("cve-2021-44228")
    cached = await provider.lookup_cve("CVE-2021-44228")

    assert record is not None
    assert record.cve_id == "CVE-2021-44228"
    assert cached == record
    assert len(requests) == 1
    request = requests[0]
    assert request.url.host == "services.nvd.nist.gov"
    assert request.url.path == "/rest/json/cves/2.0"
    assert request.url.params["cveId"] == "CVE-2021-44228"
    assert request.headers["accept"] == "application/json"
    assert "apikey" not in request.headers
    assert clock.sleeps == []


async def test_nvd_provider_searches_by_cpe_prefix() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_fixture("nvd_search.json"))

    provider = NvdProvider(_runtime(handler))
    result = await provider.search_cpe("cpe:2.3:a:apache:http_server:2.4.49", max_results=5)

    assert len(result.cves) == 5
    assert result.total_results == 6
    request = requests[0]
    assert request.url.params["virtualMatchString"] == "cpe:2.3:a:apache:http_server:2.4.49"
    assert request.url.params["resultsPerPage"] == "5"


async def test_nvd_provider_paces_anonymous_requests_at_six_seconds() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_fixture("nvd_cve.json"))

    clock = FakeClock()
    provider = NvdProvider(_runtime(handler), clock=clock, sleep=clock.sleep)
    await provider.lookup_cve("CVE-2021-44228")
    await provider.search_cpe("cpe:2.3:a:apache:http_server:2.4.49")

    assert clock.sleeps == [6.0]


async def test_nvd_provider_paces_authenticated_requests_faster_and_separates_cache() -> None:
    requests: list[httpx.Request] = []
    cache = MemoryProviderCache()

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_fixture("nvd_search.json"))

    configured = AppConfig.from_mapping({"providers": {"nvd": {"token_env": "NVD_API_KEY"}}})
    authenticated = SecretStore(configured, env={"NVD_API_KEY": "fake-key"})
    anonymous = SecretStore(configured, env={})

    clock = FakeClock()
    token_provider = NvdProvider(
        _runtime(handler, cache=cache, secrets=authenticated),
        clock=clock,
        sleep=clock.sleep,
    )
    anon_provider = NvdProvider(
        _runtime(handler, cache=cache, secrets=anonymous),
        clock=clock,
        sleep=clock.sleep,
    )

    await token_provider.search_cpe("cpe:2.3:a:apache:http_server:2.4.49")
    await token_provider.search_cpe("cpe:2.3:a:apache:http_server:2.4.49")
    await anon_provider.search_cpe("cpe:2.3:a:apache:http_server:2.4.49")

    assert len(requests) == 2
    assert requests[0].headers["apikey"] == "fake-key"
    assert "apikey" not in requests[1].headers
    assert "fake-key" not in str(requests[0].url)
    assert clock.sleeps == []


async def test_nvd_provider_respects_the_enabled_flag() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"vulnerabilities": []})

    provider = NvdProvider(_runtime(handler, settings={"nvd": ProviderConfig(enabled=False)}))
    with pytest.raises(ProviderError, match="disabled"):
        await provider.lookup_cve("CVE-2021-44228")
    assert calls == []


async def test_nvd_provider_rejects_invalid_arguments_without_a_request() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"vulnerabilities": []})

    provider = NvdProvider(_runtime(handler))
    with pytest.raises(ValueError, match="cve_id"):
        await provider.lookup_cve("not-a-cve")
    with pytest.raises(ValueError, match="cpe"):
        await provider.search_cpe("apache:http_server")
    with pytest.raises(ValueError, match="max_results"):
        await provider.search_cpe("cpe:2.3:a:apache:http_server", max_results=0)
    assert calls == []
