"""Virtual-host discovery: candidate generation, pinned requests, and calibration."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ScopeViolation
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.fuzz.vhosts import FuzzVhostsModule, VhostConfig, vhost_candidates
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope

Response = tuple[int, bytes]


class FakeVhostHttp:
    """Routes by Host header, records pinned requests, and can vary the baseline."""

    def __init__(
        self,
        routes: dict[str, Response] | None = None,
        *,
        default: Response = (200, b"<html>default page</html>"),
        fail_hosts: frozenset[str] = frozenset(),
        baseline_host: str = "example.com",
        baseline_bodies: tuple[bytes, ...] = (),
    ) -> None:
        self.routes = routes or {}
        self.default = default
        self.fail_hosts = fail_hosts
        self.baseline_host = baseline_host
        self.baseline_bodies = baseline_bodies
        self.calls: list[tuple[str, str, str, str | None, int | None]] = []
        self._baseline_index = 0

    def host_calls(self) -> list[str]:
        return [call[2] for call in self.calls]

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
        host = (headers or {}).get("Host", "")
        self.calls.append((method, url, host, address, max_redirects))
        if host in self.fail_hosts:
            raise NetworkError("simulated failure")
        if host == self.baseline_host and self.baseline_bodies:
            body = self.baseline_bodies[self._baseline_index % len(self.baseline_bodies)]
            self._baseline_index += 1
            return self._result(url, 200, body)
        status_code, body = self.routes.get(host, self.default)
        return self._result(url, status_code, body)

    @staticmethod
    def _result(url: str, status_code: int, body: bytes) -> HttpResult:
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": "text/html"},
            content=body,
        )


def _context(
    http: FakeVhostHttp,
    *,
    target: str = "example.com",
    domains: tuple[str, ...] = ("example.com",),
    ips: tuple[str, ...] = (),
    schemes: tuple[str, ...] = ("http", "https"),
    methods: tuple[str, ...] = ("GET",),
    known_assets: tuple[Asset, ...] = (),
    records: dict[str, list[str]] | None = None,
) -> ExecutionContext:
    guard, resolver = make_guard(
        make_scope(domains=domains, ips=ips, methods=methods, schemes=schemes),
        records or {"example.com": ["93.184.216.34"]},
    )
    return ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, http),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.fuzz.vhosts"),
        target=target,
        known_assets=known_assets,
    )


def _wordlist(tmp_path, *words: str) -> str:
    path = tmp_path / "vhosts.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(path)


def _config(tmp_path, *words: str, **overrides: object) -> VhostConfig:
    values: dict[str, object] = {
        "wordlist": _wordlist(tmp_path, *words),
        "include_bundled": False,
        "schemes": ("https",),
        "max_candidates": 20,
        "baseline_samples": 2,
        "concurrency": 2,
        "max_body_bytes": 4096,
    }
    values.update(overrides)
    return VhostConfig(**values)  # type: ignore[arg-type]


async def test_vhost_discovery_reports_hosts_that_differ_from_the_default(
    tmp_path,
) -> None:
    http = FakeVhostHttp(
        {
            "admin.example.com": (200, b"<html>admin console</html>"),
            "api.example.com": (200, b"<html>api documentation</html>"),
        }
    )

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "admin", "api", "missing"),
    )

    assert result.status is ModuleStatus.OK
    values = {asset.value for asset in result.assets}
    assert values == {"admin.example.com", "api.example.com"}
    assert all(asset.kind is AssetKind.HOST for asset in result.assets)
    assert all(asset.attributes["virtual_host"] is True for asset in result.assets)
    assert all(asset.attributes["address"] == "93.184.216.34" for asset in result.assets)
    assert result.metrics["discovered"] == 2
    assert result.metrics["hosts"] == 2
    assert result.metrics["requests"] == 3
    assert result.metrics["baseline_requests"] == 2
    assert result.metrics["control_requests"] == 1
    assert result.metrics["unchanged"] == 1

    finding = result.findings[0]
    assert finding.type == "fuzz.vhosts"
    assert finding.severity.value == "medium"
    assert finding.confidence.value == "high"

    assert all(call[0] == "GET" for call in http.calls)
    assert all(call[1] == "https://example.com/" for call in http.calls)
    assert all(call[3] == "93.184.216.34" for call in http.calls)
    assert all(call[4] is None for call in http.calls)
    assert http.calls[0][2] == "example.com"
    assert http.calls[1][2] == "example.com"
    assert http.calls[2][2].startswith("reconforge-")
    assert http.calls[2][2].endswith(".example.com")


async def test_vhost_discovery_filters_soft_404_and_control_matches(tmp_path) -> None:
    http = FakeVhostHttp(
        routes={"missing.example.com": (404, b"<html>not found</html>")},
    )

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "admin", "missing"),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets == ()
    assert result.findings == ()
    assert result.metrics["discovered"] == 0
    assert result.metrics["unchanged"] == 2


async def test_vhost_discovery_groups_schemes_into_one_asset(tmp_path) -> None:
    http = FakeVhostHttp(
        {"admin.example.com": (200, b"<html>admin console</html>")},
    )

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "admin", "missing", schemes=("https", "http")),
    )

    assert result.status is ModuleStatus.OK
    assert len(result.assets) == 1
    asset = result.assets[0]
    assert asset.value == "admin.example.com"
    assert asset.attributes["schemes"] == ["https", "http"]
    assert result.metrics["discovered"] == 2
    assert result.metrics["hosts"] == 1
    assert result.metrics["requests"] == 4
    assert result.metrics["baseline_requests"] == 4
    assert result.metrics["control_requests"] == 2
    assert any("SNI" in note for note in result.notes)


async def test_vhost_discovery_uses_known_in_scope_hosts_and_skips_out_of_scope_ones(
    tmp_path,
) -> None:
    known = (Asset.create(AssetKind.SUBDOMAIN, "api.example.com"),)
    http = FakeVhostHttp(
        {"api.example.com": (200, b"<html>api documentation</html>")},
    )

    result = await FuzzVhostsModule().run(
        _context(http, known_assets=known),
        _config(tmp_path, "other.test"),
    )

    assert result.status is ModuleStatus.OK
    assert {asset.value for asset in result.assets} == {"api.example.com"}
    assert result.metrics["skipped_candidates"] == 1
    assert "api.example.com" in http.host_calls()
    assert "other.test" not in http.host_calls()


async def test_vhost_discovery_skips_when_every_candidate_is_out_of_scope(
    tmp_path,
) -> None:
    result = await FuzzVhostsModule().run(
        _context(FakeVhostHttp()),
        _config(tmp_path, "other.test"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "scope" in (result.notes[0] if result.notes else "")


async def test_vhost_discovery_requires_get(tmp_path) -> None:
    result = await FuzzVhostsModule().run(
        _context(FakeVhostHttp(), methods=("HEAD",)),
        _config(tmp_path, "admin"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_vhost_discovery_requires_an_allowed_scheme(tmp_path) -> None:
    result = await FuzzVhostsModule().run(
        _context(FakeVhostHttp(), schemes=("http",)),
        _config(tmp_path, "admin", schemes=("https",)),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "scheme" in (result.notes[0] if result.notes else "")


async def test_vhost_discovery_skips_when_the_baseline_is_unstable(tmp_path) -> None:
    http = FakeVhostHttp(
        baseline_bodies=(
            b"<html>one</html>",
            b"<html>completely different second page</html>",
        )
    )

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "admin"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_vhost_discovery_skips_when_no_baseline_succeeds(tmp_path) -> None:
    http = FakeVhostHttp(fail_hosts=frozenset({"example.com"}))

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "admin"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_vhost_discovery_reports_scope_errors_as_partial(tmp_path) -> None:
    class BlockingHttp(FakeVhostHttp):
        async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
            raise ScopeViolation("blocked by test scope", target=url)

    result = await FuzzVhostsModule().run(
        _context(BlockingHttp()),
        _config(tmp_path, "admin"),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert result.assets == ()


async def test_vhost_discovery_skips_bare_labels_for_an_ip_target(tmp_path) -> None:
    result = await FuzzVhostsModule().run(
        _context(
            FakeVhostHttp(),
            target="93.184.216.34",
            domains=(),
            ips=("93.184.216.0/24",),
        ),
        _config(tmp_path, "www", "admin"),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "bare labels" in (result.notes[0] if result.notes else "")


async def test_vhost_discovery_probes_fqdns_on_an_ip_target(tmp_path) -> None:
    known = (Asset.create(AssetKind.HOST, "app.example.com"),)
    http = FakeVhostHttp(
        {"app.example.com": (200, b"<html>application</html>")},
    )

    result = await FuzzVhostsModule().run(
        _context(
            http,
            target="93.184.216.34",
            domains=(),
            ips=("93.184.216.0/24",),
            known_assets=known,
        ),
        _config(tmp_path, "www", "admin"),
    )

    assert result.status is ModuleStatus.OK
    assert {asset.value for asset in result.assets} == {"app.example.com"}
    assert http.calls[0][1] == "https://93.184.216.34/"
    assert all(call[3] == "93.184.216.34" for call in http.calls)


def test_vhost_candidates_expand_labels_and_keep_fqdns() -> None:
    candidates, truncated = vhost_candidates(
        "example.com",
        ("api.example.com", "10.0.0.5", "outside.test"),
        ("www", "admin", "docs.example.com", "bad host", "api.example.com"),
        10,
    )

    assert candidates == (
        "api.example.com",
        "www.example.com",
        "admin.example.com",
        "docs.example.com",
    )
    assert truncated is False


def test_vhost_candidates_skip_bare_labels_for_ip_targets() -> None:
    candidates, truncated = vhost_candidates(
        "93.184.216.34",
        ("app.example.com", "93.184.216.34"),
        ("www", "admin"),
        10,
    )

    assert candidates == ("app.example.com",)
    assert truncated is False


def test_vhost_candidates_stop_at_the_limit() -> None:
    candidates, truncated = vhost_candidates("example.com", (), ("a", "b", "c"), 2)

    assert candidates == ("a.example.com", "b.example.com")
    assert truncated is True


def test_vhost_candidates_require_a_positive_limit() -> None:
    with pytest.raises(ValueError, match="limit"):
        vhost_candidates("example.com", (), (), 0)


def test_vhost_config_normalizes_schemes() -> None:
    config = VhostConfig(schemes=("HTTPS", "https", " http "))

    assert config.schemes == ("https", "http")


def test_vhost_config_bounds() -> None:
    assert VhostConfig().max_candidates == 100
    with pytest.raises(ValueError, match="either"):
        VhostConfig(include_bundled=False)
    with pytest.raises(ValueError, match="scheme"):
        VhostConfig(schemes=("ftp",))
    with pytest.raises(ValueError, match="schemes"):
        VhostConfig(schemes=())
    with pytest.raises(ValueError, match="max_candidates"):
        VhostConfig(max_candidates=0)
    with pytest.raises(ValueError, match="concurrency"):
        VhostConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        VhostConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        VhostConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_body_bytes"):
        VhostConfig(max_body_bytes=1024)


async def test_vhost_discovery_reports_a_redirecting_host(tmp_path) -> None:
    http = FakeVhostHttp(
        {"redirect.example.com": (301, b"")},
    )

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "redirect"),
    )

    assert result.status is ModuleStatus.OK
    assert {asset.value for asset in result.assets} == {"redirect.example.com"}
    assert result.assets[0].attributes["status_code"] == 301


async def test_vhost_discovery_uses_info_severity_for_non_sensitive_labels(
    tmp_path,
) -> None:
    http = FakeVhostHttp(
        {"blog.example.com": (200, b"<html>blog index</html>")},
    )

    result = await FuzzVhostsModule().run(
        _context(http),
        _config(tmp_path, "blog"),
    )

    assert result.status is ModuleStatus.OK
    assert result.findings[0].severity.value == "info"
