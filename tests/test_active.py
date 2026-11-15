"""Active reconnaissance: bounded TCP connect scanning and port scope checks."""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import ssl
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ScanCancelled, ScopeViolation
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, DenialReason, ModuleStatus
from reconforge.modules.active.crawl import ActiveCrawlModule, CrawlConfig
from reconforge.modules.active.headers import ActiveHeadersModule, HeaderAnalysisConfig
from reconforge.modules.active.http import ActiveHttpModule, HttpProbeConfig
from reconforge.modules.active.methods import ActiveMethodsModule, MethodCheckConfig
from reconforge.modules.active.ports import ActivePortsModule, PortScanConfig
from reconforge.modules.active.screenshots import ActiveScreenshotsModule, ScreenshotConfig
from reconforge.modules.active.services import ActiveServicesModule, ServiceDetectConfig
from reconforge.modules.active.tech import ActiveTechModule, TechFingerprintConfig
from reconforge.modules.active.tls import ActiveTlsModule, TlsAnalysisConfig
from reconforge.net import ports as net_ports
from reconforge.net import tls as tls_module
from reconforge.net.browser import NoBrowser
from reconforge.net.browser_impl import build_browser
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.net.ports import TcpConnector, TcpProbe, TcpState
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.net.tls import TlsCertificate, TlsInspector, TlsProbe
from reconforge.scope.models import ScopeSpec
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


class FakeTcp:
    """Routes address/port pairs to probe outcomes and records calls."""

    def __init__(self, responses: dict[tuple[str, int], TcpProbe] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[tuple[str, int, float]] = []

    async def connect(self, address: str, port: int, *, timeout_s: float) -> TcpProbe:
        self.calls.append((address, port, timeout_s))
        return self.responses.get((address, port), TcpProbe(address, port, TcpState.CLOSED))


class RecordingLimiter:
    def __init__(self) -> None:
        self.hosts: list[str] = []

    async def acquire(self, host: str) -> None:
        self.hosts.append(host)


class FakeHttp:
    """Returns configured response snapshots and records scoped requests."""

    def __init__(
        self,
        responses: dict[str, HttpResult] | None = None,
        failures: dict[str, BaseException] | None = None,
    ) -> None:
        self.responses = responses or {}
        self.failures = failures or {}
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
        failure = self.failures.get(url)
        if failure is not None:
            raise failure
        return self.responses.get(url, HttpResult(url=url, status_code=200))


class FakeTls:
    """Returns configured handshake outcomes and records inspection calls."""

    def __init__(self, probes: dict[tuple[str, int], TlsProbe] | None = None) -> None:
        self.probes = probes or {}
        self.calls: list[tuple[str, int, str, float]] = []

    async def inspect(
        self,
        address: str,
        port: int,
        *,
        server_hostname: str,
        timeout_s: float,
    ) -> TlsProbe:
        self.calls.append((address, port, server_hostname, timeout_s))
        return self.probes.get((address, port), TlsProbe(address, port))


def _open(address: str, port: int) -> TcpProbe:
    return TcpProbe(address, port, TcpState.OPEN, elapsed_ms=2.0)


def _context(
    tcp: FakeTcp,
    *,
    target: str = "example.com",
    scope: ScopeSpec | None = None,
    records: dict[str, list[str]] | None = None,
    known_assets: tuple[Asset, ...] = (),
    cancel: CancellationToken | None = None,
    limiter: RecordingLimiter | None = None,
    http: FakeHttp | None = None,
    tls: FakeTls | None = None,
    browser: Any | None = None,
) -> ExecutionContext:
    guard, resolver = make_guard(
        scope or make_scope(domains=("example.com",)),
        records or {"example.com": ["93.184.216.34"]},
    )
    ctx = ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, http or object()),
        resolver=cast(AddressResolver, resolver),
        cancel=cancel or CancellationToken(),
        logger=logging.getLogger("test.active"),
        target=target,
        tcp=cast(TcpConnector, tcp),
        tls=cast(TlsInspector, tls or object()),
        limiter=cast(HostRateLimiter, limiter or RecordingLimiter()),
        known_assets=known_assets,
    )
    if browser is not None:
        return dataclasses.replace(ctx, browser=browser)
    return ctx


async def test_port_scan_emits_service_assets_for_open_ports() -> None:
    tcp = FakeTcp(
        {
            ("93.184.216.34", 80): _open("93.184.216.34", 80),
            ("93.184.216.34", 443): _open("93.184.216.34", 443),
        }
    )
    limiter = RecordingLimiter()

    result = await ActivePortsModule().run(
        _context(tcp, limiter=limiter),
        PortScanConfig(ports=(80, 443, 22)),
    )

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {"example.com:80/tcp", "example.com:443/tcp"}
    assert assets["example.com:443/tcp"].kind is AssetKind.SERVICE
    assert assets["example.com:443/tcp"].attributes["address"] == "93.184.216.34"
    assert assets["example.com:443/tcp"].attributes["state"] == "open"
    assert result.metrics["open"] == 2
    assert result.metrics["closed"] == 1
    assert result.metrics["attempts"] == 3
    assert limiter.hosts == ["example.com"] * 3
    assert tcp.calls == [
        ("93.184.216.34", 80, 2.0),
        ("93.184.216.34", 443, 2.0),
        ("93.184.216.34", 22, 2.0),
    ]
    assert result.findings[0].type == "active.ports"
    assert result.findings[0].evidence["open"] == 2


async def test_port_scan_consumes_in_scope_known_hosts_only() -> None:
    known = (
        Asset.create(AssetKind.SUBDOMAIN, "www.example.com"),
        Asset.create(AssetKind.SUBDOMAIN, "evil.example.net"),
        Asset.create(AssetKind.IP, "8.8.8.8"),
    )
    tcp = FakeTcp(
        {
            ("93.184.216.34", 443): _open("93.184.216.34", 443),
            ("93.184.216.35", 443): _open("93.184.216.35", 443),
        }
    )

    result = await ActivePortsModule().run(
        _context(
            tcp,
            records={
                "example.com": ["93.184.216.34"],
                "www.example.com": ["93.184.216.35"],
            },
            known_assets=known,
        ),
        PortScanConfig(ports=(443,)),
    )

    assert {asset.value for asset in result.assets} == {
        "example.com:443/tcp",
        "www.example.com:443/tcp",
    }
    assert [call[0] for call in tcp.calls] == ["93.184.216.34", "93.184.216.35"]


async def test_port_scan_filters_ports_outside_the_scope_allowlist() -> None:
    tcp = FakeTcp(
        {
            ("93.184.216.34", 22): _open("93.184.216.34", 22),
            ("93.184.216.34", 443): _open("93.184.216.34", 443),
        }
    )

    result = await ActivePortsModule().run(
        _context(tcp, scope=make_scope(domains=("example.com",), ports=(443,))),
        PortScanConfig(ports=(22, 443)),
    )

    assert tcp.calls == [("93.184.216.34", 443, 2.0)]
    assert result.metrics["scope_filtered_ports"] == 1
    assert {asset.value for asset in result.assets} == {"example.com:443/tcp"}


async def test_port_scan_reports_unresolvable_hosts_and_keeps_scanning() -> None:
    tcp = FakeTcp({("93.184.216.34", 80): _open("93.184.216.34", 80)})
    known = (Asset.create(AssetKind.SUBDOMAIN, "missing.example.com"),)

    result = await ActivePortsModule().run(
        _context(tcp, known_assets=known),
        PortScanConfig(ports=(80,)),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert result.metrics["hosts"] == 2
    assert result.metrics["hosts_resolved"] == 1
    assert {asset.value for asset in result.assets} == {"example.com:80/tcp"}


async def test_port_scan_rejects_resolved_addresses_outside_scope() -> None:
    tcp = FakeTcp({("93.184.216.34", 80): _open("93.184.216.34", 80)})
    known = (Asset.create(AssetKind.SUBDOMAIN, "rebind.example.com"),)

    result = await ActivePortsModule().run(
        _context(
            tcp,
            records={
                "example.com": ["93.184.216.34"],
                "rebind.example.com": ["10.0.0.5"],
            },
            known_assets=known,
        ),
        PortScanConfig(ports=(80,)),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert any(error.code == "scope.denied" for error in result.errors)
    assert [call[0] for call in tcp.calls] == ["93.184.216.34"]


async def test_port_scan_cancels_before_connecting() -> None:
    token = CancellationToken()
    token.cancel("operator stop")
    tcp = FakeTcp()

    with pytest.raises(ScanCancelled):
        await ActivePortsModule().run(
            _context(tcp, cancel=token),
            PortScanConfig(ports=(80,)),
        )

    assert tcp.calls == []


async def test_port_scan_supports_an_ip_target() -> None:
    tcp = FakeTcp({("93.184.216.34", 443): _open("93.184.216.34", 443)})

    result = await ActivePortsModule().run(
        _context(
            tcp,
            target="93.184.216.34",
            scope=make_scope(domains=(), ips=("93.184.216.0/24",)),
            records={},
        ),
        PortScanConfig(ports=(443,)),
    )

    assert result.status is ModuleStatus.OK
    assert {asset.value for asset in result.assets} == {"93.184.216.34:443/tcp"}


def test_port_scan_config_bounds() -> None:
    assert PortScanConfig(ports=[80, 80]).ports == (80,)
    assert PortScanConfig(ports=80).ports == (80,)
    with pytest.raises(ValueError, match="at least one"):
        PortScanConfig(ports=())
    with pytest.raises(ValueError, match="between 1 and 65535"):
        PortScanConfig(ports=(0,))
    with pytest.raises(ValueError, match="between 1 and 65535"):
        PortScanConfig(ports=(True,))
    with pytest.raises(ValueError, match="at most 1024"):
        PortScanConfig(ports=tuple(range(1, 1026)))
    with pytest.raises(ValueError, match="max_hosts"):
        PortScanConfig(max_hosts=0)
    with pytest.raises(ValueError, match="max_addresses"):
        PortScanConfig(max_addresses=0)
    with pytest.raises(ValueError, match="concurrency"):
        PortScanConfig(concurrency=0)
    with pytest.raises(ValueError, match="connect_timeout_s"):
        PortScanConfig(connect_timeout_s=0)


class _FakeWriter:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


async def test_tcp_connector_classifies_an_open_port(monkeypatch: pytest.MonkeyPatch) -> None:
    writer = _FakeWriter()

    async def fake_open(address: str, port: int) -> tuple[object, _FakeWriter]:
        return object(), writer

    monkeypatch.setattr(net_ports.asyncio, "open_connection", fake_open)

    probe = await TcpConnector().connect("93.184.216.34", 443, timeout_s=1.0)

    assert probe.state is TcpState.OPEN
    assert probe.address == "93.184.216.34"
    assert probe.port == 443
    assert probe.elapsed_ms >= 0
    assert writer.closed is True


async def test_tcp_connector_classifies_refused_timeout_and_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def refuse(address: str, port: int) -> tuple[object, _FakeWriter]:
        raise ConnectionRefusedError

    monkeypatch.setattr(net_ports.asyncio, "open_connection", refuse)
    refused = await TcpConnector().connect("93.184.216.34", 80, timeout_s=1.0)
    assert refused.state is TcpState.CLOSED

    async def timeout(address: str, port: int) -> tuple[object, _FakeWriter]:
        raise TimeoutError

    monkeypatch.setattr(net_ports.asyncio, "open_connection", timeout)
    timed_out = await TcpConnector().connect("93.184.216.34", 80, timeout_s=1.0)
    assert timed_out.state is TcpState.TIMEOUT

    async def unreachable(address: str, port: int) -> tuple[object, _FakeWriter]:
        raise OSError("network unreachable")

    monkeypatch.setattr(net_ports.asyncio, "open_connection", unreachable)
    failed = await TcpConnector().connect("93.184.216.34", 80, timeout_s=1.0)
    assert failed.state is TcpState.ERROR
    assert failed.error == "OSError"


async def test_tcp_connector_rejects_invalid_arguments() -> None:
    with pytest.raises(ValueError, match="IP literal"):
        await TcpConnector().connect("example.com", 80, timeout_s=1.0)
    with pytest.raises(ValueError, match="between 1 and 65535"):
        await TcpConnector().connect("93.184.216.34", 0, timeout_s=1.0)
    with pytest.raises(ValueError, match="timeout"):
        await TcpConnector().connect("93.184.216.34", 80, timeout_s=0)


def _known_service(
    host: str,
    port: int,
    address: str,
    *,
    source: str = "active.ports",
) -> Asset:
    return Asset.create(
        AssetKind.SERVICE,
        f"{host}:{port}/tcp",
        in_scope=True,
        attributes={
            "source": source,
            "host": host,
            "port": port,
            "protocol": "tcp",
            "address": address,
        },
    )


def _tls_probe(address: str, port: int) -> TlsProbe:
    return TlsProbe(
        address=address,
        port=port,
        detected=True,
        trusted=True,
        protocol="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        bits=128,
        alpn="h2",
        certificate=TlsCertificate(
            subject="example.com",
            issuer="Test CA",
            serial="01",
            not_after="2030-01-01T00:00:00+00:00",
            sans=("DNS:example.com",),
        ),
    )


async def test_service_detection_consumes_port_scan_assets() -> None:
    tcp = FakeTcp()
    http = FakeHttp(
        {
            "https://example.com:443/": HttpResult(
                url="https://example.com:443/",
                status_code=200,
                headers={"server": "nginx"},
            )
        }
    )
    tls = FakeTls({("93.184.216.34", 443): _tls_probe("93.184.216.34", 443)})
    limiter = RecordingLimiter()

    result = await ActiveServicesModule().run(
        _context(
            tcp,
            known_assets=(_known_service("example.com", 443, "93.184.216.34"),),
            http=http,
            tls=tls,
            limiter=limiter,
        ),
        ServiceDetectConfig(ports=(443,)),
    )

    assert result.status is ModuleStatus.OK
    assert tcp.calls == []
    assert http.calls == [("HEAD", "https://example.com:443/", 0)]
    assert tls.calls == [("93.184.216.34", 443, "example.com", 5.0)]
    assert limiter.hosts == ["example.com"]

    assets = {asset.value: asset for asset in result.assets}
    asset = assets["example.com:443/tcp"]
    assert asset.kind is AssetKind.SERVICE
    assert asset.attributes["service"] == "https"
    assert asset.attributes["http_status"] == 200
    assert asset.attributes["http_server"] == "nginx"
    assert asset.attributes["tls"] is True
    assert asset.attributes["tls_trusted"] is True
    assert asset.attributes["tls_protocol"] == "TLSv1.3"
    assert asset.attributes["tls_sans"] == ["DNS:example.com"]
    assert result.metrics["known_service_assets"] == 1
    assert result.metrics["tls"] == 1
    assert result.metrics["http"] == 1
    assert result.findings[0].evidence["identified"] == 1


async def test_service_detection_falls_back_to_its_own_scan() -> None:
    tcp = FakeTcp({("93.184.216.34", 22): _open("93.184.216.34", 22)})

    result = await ActiveServicesModule().run(
        _context(tcp),
        ServiceDetectConfig(ports=(22, 80), probe_http=False, probe_tls=False),
    )

    assert result.status is ModuleStatus.OK
    assert tcp.calls == [
        ("93.184.216.34", 22, 2.0),
        ("93.184.216.34", 80, 2.0),
    ]
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {"example.com:22/tcp"}
    assert assets["example.com:22/tcp"].attributes["service"] == "ssh"
    assert result.metrics["open"] == 1
    assert result.metrics["candidates"] == 1
    assert result.metrics["known_service_assets"] == 0


async def test_service_detection_filters_ports_outside_scope() -> None:
    tcp = FakeTcp()
    known = (
        _known_service("example.com", 22, "93.184.216.34"),
        _known_service("example.com", 443, "93.184.216.34"),
    )

    result = await ActiveServicesModule().run(
        _context(
            tcp,
            scope=make_scope(domains=("example.com",), ports=(443,)),
            known_assets=known,
        ),
        ServiceDetectConfig(ports=(22, 443), probe_http=False, probe_tls=False),
    )

    assert tcp.calls == []
    assert result.metrics["scope_filtered_ports"] == 1
    assert {asset.value for asset in result.assets} == {"example.com:443/tcp"}


async def test_service_detection_reports_out_of_scope_known_addresses() -> None:
    tcp = FakeTcp()
    known = (_known_service("example.com", 80, "10.0.0.5"),)

    result = await ActiveServicesModule().run(
        _context(tcp, known_assets=known),
        ServiceDetectConfig(ports=(80,), probe_http=False, probe_tls=False),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert any(error.code == "scope.denied" for error in result.errors)
    assert result.assets == ()


async def test_service_detection_cancels_before_identifying() -> None:
    token = CancellationToken()
    token.cancel("operator stop")
    tcp = FakeTcp()

    with pytest.raises(ScanCancelled):
        await ActiveServicesModule().run(
            _context(
                tcp,
                known_assets=(_known_service("example.com", 80, "93.184.216.34"),),
                cancel=token,
            ),
            ServiceDetectConfig(ports=(80,), probe_http=False, probe_tls=False),
        )

    assert tcp.calls == []


def test_service_detection_config_bounds() -> None:
    assert ServiceDetectConfig(ports=[443, 443]).ports == (443,)
    assert ServiceDetectConfig(ports=443).ports == (443,)
    with pytest.raises(ValueError, match="at least one"):
        ServiceDetectConfig(ports=())
    with pytest.raises(ValueError, match="max_hosts"):
        ServiceDetectConfig(max_hosts=0)
    with pytest.raises(ValueError, match="max_addresses"):
        ServiceDetectConfig(max_addresses=0)
    with pytest.raises(ValueError, match="concurrency"):
        ServiceDetectConfig(concurrency=0)
    with pytest.raises(ValueError, match="connect_timeout_s"):
        ServiceDetectConfig(connect_timeout_s=0)
    with pytest.raises(ValueError, match="tls_timeout_s"):
        ServiceDetectConfig(tls_timeout_s=0)
    with pytest.raises(ValueError, match="probe_http must be a boolean"):
        ServiceDetectConfig(probe_http=cast(bool, "yes"))


class _FakeSslObject:
    def __init__(
        self,
        certificate: dict[str, object] | None,
        *,
        der: bytes | None = b"leaf-certificate",
        chain: tuple[bytes, ...] = (),
    ) -> None:
        self._certificate = certificate or {}
        self._der = der
        self._chain = chain

    def version(self) -> str:
        return "TLSv1.3"

    def cipher(self) -> tuple[str, str, int]:
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def getpeercert(self, binary_form: bool = False) -> object:
        if binary_form:
            return self._der
        return self._certificate

    def get_unverified_chain(self) -> tuple[_FakeChainItem, ...]:
        return tuple(_FakeChainItem(der) for der in self._chain)

    def selected_alpn_protocol(self) -> str:
        return "h2"


class _FakeChainItem:
    def __init__(self, der: bytes) -> None:
        self._der = der

    def public_bytes(self) -> bytes:
        return self._der


class _FakeTlsWriter:
    def __init__(self, ssl_object: _FakeSslObject) -> None:
        self.ssl_object = ssl_object
        self.closed = False

    def get_extra_info(self, name: str) -> object:
        return self.ssl_object if name == "ssl_object" else None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


_CERTIFICATE = {
    "subject": ((("commonName", "example.com"),),),
    "issuer": ((("commonName", "Test CA"),),),
    "serialNumber": "01",
    "notBefore": "Jan  1 00:00:00 2029 GMT",
    "notAfter": "Jan  1 00:00:00 2030 GMT",
    "subjectAltName": (("DNS", "example.com"), ("IP Address", "93.184.216.34")),
}


async def test_tls_inspector_reports_verified_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    leaf = b"leaf-certificate"
    chain = (leaf, b"intermediate-certificate")
    writer = _FakeTlsWriter(_FakeSslObject(_CERTIFICATE, der=leaf, chain=chain))

    async def fake_open(address: str, port: int, **kwargs: object) -> tuple[object, _FakeTlsWriter]:
        context = cast(ssl.SSLContext, kwargs["ssl"])
        assert context.verify_mode is not ssl.CERT_NONE
        return object(), writer

    monkeypatch.setattr(tls_module.asyncio, "open_connection", fake_open)

    probe = await TlsInspector().inspect(
        "93.184.216.34",
        443,
        server_hostname="example.com",
        timeout_s=1.0,
    )

    assert probe.detected is True
    assert probe.trusted is True
    assert probe.protocol == "TLSv1.3"
    assert probe.cipher == "TLS_AES_128_GCM_SHA256"
    assert probe.bits == 128
    assert probe.alpn == "h2"
    assert probe.certificate is not None
    assert probe.certificate.subject == "example.com"
    assert probe.certificate.issuer == "Test CA"
    assert probe.certificate.serial == "01"
    assert probe.certificate.not_after == "2030-01-01T00:00:00+00:00"
    assert probe.certificate.sans == (
        "DNS:example.com",
        "IP Address:93.184.216.34",
    )
    assert probe.certificate.fingerprint_sha256 == hashlib.sha256(leaf).hexdigest()
    assert probe.chain_sha256 == (
        hashlib.sha256(leaf).hexdigest(),
        hashlib.sha256(b"intermediate-certificate").hexdigest(),
    )
    assert writer.closed is True


async def test_tls_inspector_retries_untrusted_certificates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writer = _FakeTlsWriter(_FakeSslObject(None))
    calls = 0

    async def fake_open(address: str, port: int, **kwargs: object) -> tuple[object, _FakeTlsWriter]:
        nonlocal calls
        calls += 1
        context = cast(ssl.SSLContext, kwargs["ssl"])
        if context.verify_mode is not ssl.CERT_NONE:
            raise ssl.SSLCertVerificationError(1, "certificate verify failed")
        return object(), writer

    monkeypatch.setattr(tls_module.asyncio, "open_connection", fake_open)

    probe = await TlsInspector().inspect(
        "93.184.216.34",
        443,
        server_hostname="example.com",
        timeout_s=1.0,
    )

    assert calls == 2
    assert probe.detected is True
    assert probe.trusted is False
    assert probe.certificate is not None
    assert probe.certificate.subject is None
    assert probe.certificate.fingerprint_sha256 == hashlib.sha256(b"leaf-certificate").hexdigest()
    assert probe.certificate_error == "certificate verify failed"


async def test_tls_inspector_classifies_timeouts_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def timeout(address: str, port: int, **kwargs: object) -> tuple[object, _FakeTlsWriter]:
        raise TimeoutError

    monkeypatch.setattr(tls_module.asyncio, "open_connection", timeout)
    timed_out = await TlsInspector().inspect(
        "93.184.216.34", 443, server_hostname="example.com", timeout_s=1.0
    )
    assert timed_out.detected is False
    assert timed_out.error == "timeout"

    async def unreachable(
        address: str, port: int, **kwargs: object
    ) -> tuple[object, _FakeTlsWriter]:
        raise OSError("network unreachable")

    monkeypatch.setattr(tls_module.asyncio, "open_connection", unreachable)
    failed = await TlsInspector().inspect(
        "93.184.216.34", 443, server_hostname="example.com", timeout_s=1.0
    )
    assert failed.detected is False
    assert failed.error == "OSError"


async def test_tls_inspector_rejects_invalid_arguments() -> None:
    with pytest.raises(ValueError, match="IP literal"):
        await TlsInspector().inspect(
            "example.com", 443, server_hostname="example.com", timeout_s=1.0
        )
    with pytest.raises(ValueError, match="between 1 and 65535"):
        await TlsInspector().inspect(
            "93.184.216.34", 0, server_hostname="example.com", timeout_s=1.0
        )
    with pytest.raises(ValueError, match="server_hostname"):
        await TlsInspector().inspect("93.184.216.34", 443, server_hostname="", timeout_s=1.0)
    with pytest.raises(ValueError, match="timeout"):
        await TlsInspector().inspect(
            "93.184.216.34", 443, server_hostname="example.com", timeout_s=0
        )


def _web_service(host: str, port: int, scheme: str) -> Asset:
    return Asset.create(
        AssetKind.SERVICE,
        f"{host}:{port}/tcp",
        in_scope=True,
        attributes={
            "source": "active.services",
            "host": host,
            "port": port,
            "protocol": "tcp",
            "service": scheme,
            "http_scheme": scheme,
        },
    )


async def test_http_probe_consumes_web_service_assets() -> None:
    content = b"<html><head><title>  Example &amp;   Co </title></head></html>"
    http = FakeHttp(
        {
            "https://example.com:443/": HttpResult(
                url="https://example.com:443/home",
                status_code=200,
                headers={
                    "server": "nginx",
                    "content-type": "text/html; charset=utf-8",
                    "strict-transport-security": "max-age=31536000",
                    "set-cookie": "session=secret",
                },
                content=content,
                redirects=("https://example.com:443/home",),
                elapsed_ms=12.5,
            )
        }
    )

    result = await ActiveHttpModule().run(
        _context(
            FakeTcp(),
            known_assets=(
                _web_service("example.com", 443, "https"),
                _known_service("example.com", 22, "93.184.216.34"),
            ),
            http=http,
        ),
        HttpProbeConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [("GET", "https://example.com:443/", 5)]
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {"https://example.com/home"}
    asset = assets["https://example.com/home"]
    assert asset.kind is AssetKind.URL
    assert asset.attributes["status_code"] == 200
    assert asset.attributes["title"] == "Example & Co"
    assert asset.attributes["server"] == "nginx"
    assert asset.attributes["content_type"] == "text/html; charset=utf-8"
    assert asset.attributes["redirected"] is True
    assert asset.attributes["redirects"] == ["https://example.com:443/home"]
    assert asset.attributes["content_length"] == len(content)
    assert asset.attributes["port"] == 443
    assert asset.attributes["scheme"] == "https"
    assert asset.attributes["host"] == "example.com"
    assert asset.attributes["target_source"] == "active.services"
    assert asset.attributes["headers"] == {
        "content-type": "text/html; charset=utf-8",
        "server": "nginx",
        "strict-transport-security": "max-age=31536000",
    }
    assert "set-cookie" not in asset.attributes["headers"]
    assert len(str(asset.attributes["content_sha256"])) == 64
    assert result.metrics["responded"] == 1
    assert result.metrics["redirected"] == 1
    assert result.findings[0].evidence["targets"] == 1


async def test_http_probe_falls_back_when_no_service_assets() -> None:
    http = FakeHttp(
        responses={"http://example.com/": HttpResult(url="http://example.com/", status_code=204)},
        failures={"https://example.com/": NetworkError("connection refused")},
    )

    result = await ActiveHttpModule().run(
        _context(FakeTcp(), http=http),
        HttpProbeConfig(),
    )

    assert http.calls == [
        ("GET", "https://example.com/", 5),
        ("GET", "http://example.com/", 5),
    ]
    assert {asset.value for asset in result.assets} == {"http://example.com/"}
    assert result.metrics["targets"] == 1
    assert result.metrics["responded"] == 1
    assert result.metrics["failed"] == 1
    assert result.metrics["errors"] == 0


async def test_http_probe_skips_when_services_are_not_web() -> None:
    http = FakeHttp()

    result = await ActiveHttpModule().run(
        _context(
            FakeTcp(),
            known_assets=(_known_service("example.com", 22, "93.184.216.34"),),
            http=http,
        ),
        HttpProbeConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert http.calls == []
    assert "none identified as a web service" in result.notes[0]


async def test_http_probe_reports_scope_violations_as_errors() -> None:
    http = FakeHttp(
        failures={
            "https://example.com:443/": ScopeViolation(
                "redirect escaped scope",
                target="http://elsewhere.invalid/",
            )
        }
    )

    result = await ActiveHttpModule().run(
        _context(
            FakeTcp(),
            known_assets=(_web_service("example.com", 443, "https"),),
            http=http,
        ),
        HttpProbeConfig(),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert [error.code for error in result.errors] == ["scope.denied"]
    assert result.metrics["errors"] == 1
    assert result.metrics["failed"] == 0
    assert result.assets == ()


async def test_http_probe_cancels_before_requesting() -> None:
    token = CancellationToken()
    token.cancel("operator stop")
    http = FakeHttp()

    with pytest.raises(ScanCancelled):
        await ActiveHttpModule().run(
            _context(
                FakeTcp(),
                known_assets=(_web_service("example.com", 443, "https"),),
                http=http,
                cancel=token,
            ),
            HttpProbeConfig(),
        )

    assert http.calls == []


async def test_http_probe_truncates_titles_and_ignores_blank_ones() -> None:
    long_title = "a" * 500
    http = FakeHttp(
        {
            "https://example.com:443/": HttpResult(
                url="https://example.com:443/",
                status_code=200,
                content=f"<title>{long_title}</title>".encode(),
            )
        }
    )

    result = await ActiveHttpModule().run(
        _context(
            FakeTcp(),
            known_assets=(
                _web_service("example.com", 443, "https"),
                _web_service("example.com", 8443, "https"),
            ),
            http=http,
        ),
        HttpProbeConfig(),
    )

    assets = {asset.value: asset for asset in result.assets}
    assert len(str(assets["https://example.com/"].attributes["title"])) == 200

    blank = FakeHttp(
        {
            "https://example.com:443/": HttpResult(
                url="https://example.com:443/",
                status_code=200,
                content=b"<title>   </title>",
            )
        }
    )
    blank_result = await ActiveHttpModule().run(
        _context(
            FakeTcp(),
            known_assets=(_web_service("example.com", 443, "https"),),
            http=blank,
        ),
        HttpProbeConfig(),
    )
    assert "title" not in blank_result.assets[0].attributes


def test_http_probe_config_bounds() -> None:
    assert HttpProbeConfig(schemes="https").schemes == ("https",)
    assert HttpProbeConfig(schemes=["https", "https"]).schemes == ("https",)
    with pytest.raises(ValueError, match="max_hosts"):
        HttpProbeConfig(max_hosts=0)
    with pytest.raises(ValueError, match="concurrency"):
        HttpProbeConfig(concurrency=0)
    with pytest.raises(ValueError, match="unsupported scheme"):
        HttpProbeConfig(schemes=("ftp",))
    with pytest.raises(ValueError, match="at least one scheme"):
        HttpProbeConfig(schemes=())
    with pytest.raises(ValueError, match="max_redirects"):
        HttpProbeConfig(max_redirects=11)


def _tls_service(host: str, port: int, address: str) -> Asset:
    return Asset.create(
        AssetKind.SERVICE,
        f"{host}:{port}/tcp",
        in_scope=True,
        attributes={
            "source": "active.services",
            "host": host,
            "port": port,
            "protocol": "tcp",
            "address": address,
            "tls": True,
            "tls_trusted": True,
        },
    )


def _custom_tls_probe(
    address: str,
    port: int,
    *,
    protocol: str = "TLSv1.3",
    trusted: bool = True,
    not_after: str | None = None,
    fingerprint: str = "ab" * 32,
    certificate_error: str | None = None,
    chain: tuple[str, ...] = (),
) -> TlsProbe:
    return TlsProbe(
        address=address,
        port=port,
        detected=True,
        trusted=trusted,
        protocol=protocol,
        cipher="TLS_AES_128_GCM_SHA256",
        bits=128,
        alpn="h2",
        certificate=TlsCertificate(
            subject="example.com",
            issuer="Test CA",
            serial="01",
            not_after=not_after,
            sans=("DNS:example.com",),
            fingerprint_sha256=fingerprint,
        ),
        chain_sha256=chain,
        certificate_error=certificate_error,
        elapsed_ms=3.0,
    )


async def test_tls_analysis_consumes_tls_service_assets() -> None:
    probe = _custom_tls_probe(
        "93.184.216.34",
        443,
        not_after=(datetime.now(UTC) + timedelta(days=90)).isoformat(),
        chain=("cd" * 32,),
    )
    tls = FakeTls({("93.184.216.34", 443): probe})
    limiter = RecordingLimiter()

    result = await ActiveTlsModule().run(
        _context(
            FakeTcp(),
            known_assets=(_tls_service("example.com", 443, "93.184.216.34"),),
            tls=tls,
            limiter=limiter,
        ),
        TlsAnalysisConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert tls.calls == [("93.184.216.34", 443, "example.com", 5.0)]
    assert limiter.hosts == ["example.com"]
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {"example.com:443/tcp", "ab" * 32}
    service = assets["example.com:443/tcp"]
    assert service.kind is AssetKind.SERVICE
    assert service.attributes["tls_protocol"] == "TLSv1.3"
    assert service.attributes["tls_trusted"] is True
    assert service.attributes["tls_fingerprint"] == "ab" * 32
    assert service.attributes["tls_chain"] == ["cd" * 32]
    assert service.attributes["tls_days_remaining"] in {89, 90}
    certificate = assets["ab" * 32]
    assert certificate.kind is AssetKind.CERTIFICATE
    assert certificate.attributes["subject"] == "example.com"
    assert certificate.attributes["hosts"] == ["example.com:443/tcp"]
    assert result.metrics["known_tls_services"] == 1
    assert result.metrics["tls"] == 1
    assert result.metrics["trusted"] == 1
    assert result.metrics["chains"] == 1
    assert result.findings[0].type == "active.tls"


async def test_tls_analysis_reports_untrusted_expired_and_weak_endpoints() -> None:
    soon = (datetime.now(UTC) + timedelta(days=10)).isoformat()
    past = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    tls = FakeTls(
        {
            ("93.184.216.34", 443): _custom_tls_probe(
                "93.184.216.34", 443, protocol="TLSv1", not_after=soon
            ),
            ("93.184.216.34", 8443): _custom_tls_probe(
                "93.184.216.34",
                8443,
                trusted=False,
                not_after=past,
                fingerprint="ef" * 32,
                certificate_error="certificate verify failed",
            ),
        }
    )

    result = await ActiveTlsModule().run(
        _context(
            FakeTcp(),
            known_assets=(
                _tls_service("example.com", 443, "93.184.216.34"),
                _tls_service("example.com", 8443, "93.184.216.34"),
            ),
            tls=tls,
        ),
        TlsAnalysisConfig(expiry_warning_days=30),
    )

    assert result.metrics["tls"] == 2
    assert result.metrics["untrusted"] == 1
    assert result.metrics["expired"] == 1
    assert result.metrics["expiring"] == 1
    assert result.metrics["weak_protocol"] == 1
    assert {finding.type for finding in result.findings} == {
        "active.tls",
        "active.tls.expired",
        "active.tls.expiring",
        "active.tls.untrusted",
        "active.tls.weak_protocol",
    }


async def test_tls_analysis_falls_back_to_its_own_scan() -> None:
    tcp = FakeTcp({("93.184.216.34", 443): _open("93.184.216.34", 443)})
    tls = FakeTls(
        {
            ("93.184.216.34", 443): _custom_tls_probe(
                "93.184.216.34",
                443,
                not_after=(datetime.now(UTC) + timedelta(days=90)).isoformat(),
            )
        }
    )

    result = await ActiveTlsModule().run(
        _context(tcp, tls=tls),
        TlsAnalysisConfig(ports=(443,)),
    )

    assert tcp.calls == [("93.184.216.34", 443, 2.0)]
    assert tls.calls == [("93.184.216.34", 443, "example.com", 5.0)]
    assert result.metrics["open"] == 1
    assert result.metrics["known_tls_services"] == 0
    assert result.metrics["tls"] == 1


async def test_tls_analysis_filters_ports_outside_scope() -> None:
    tls = FakeTls(
        {
            ("93.184.216.34", 443): _custom_tls_probe(
                "93.184.216.34",
                443,
                not_after=(datetime.now(UTC) + timedelta(days=90)).isoformat(),
            )
        }
    )

    result = await ActiveTlsModule().run(
        _context(
            FakeTcp(),
            scope=make_scope(domains=("example.com",), ports=(443,)),
            known_assets=(
                _tls_service("example.com", 443, "93.184.216.34"),
                _tls_service("example.com", 8443, "93.184.216.34"),
            ),
            tls=tls,
        ),
        TlsAnalysisConfig(),
    )

    assert result.metrics["scope_filtered_ports"] == 1
    assert tls.calls == [("93.184.216.34", 443, "example.com", 5.0)]
    assert {asset.value for asset in result.assets} >= {"example.com:443/tcp"}


async def test_tls_analysis_cancels_before_handshaking() -> None:
    token = CancellationToken()
    token.cancel("operator stop")
    tls = FakeTls()

    with pytest.raises(ScanCancelled):
        await ActiveTlsModule().run(
            _context(
                FakeTcp(),
                known_assets=(_tls_service("example.com", 443, "93.184.216.34"),),
                tls=tls,
                cancel=token,
            ),
            TlsAnalysisConfig(),
        )

    assert tls.calls == []


def test_tls_analysis_config_bounds() -> None:
    assert TlsAnalysisConfig(ports=[443, 443]).ports == (443,)
    with pytest.raises(ValueError, match="max_hosts"):
        TlsAnalysisConfig(max_hosts=0)
    with pytest.raises(ValueError, match="max_addresses"):
        TlsAnalysisConfig(max_addresses=0)
    with pytest.raises(ValueError, match="concurrency"):
        TlsAnalysisConfig(concurrency=0)
    with pytest.raises(ValueError, match="connect_timeout_s"):
        TlsAnalysisConfig(connect_timeout_s=0)
    with pytest.raises(ValueError, match="handshake_timeout_s"):
        TlsAnalysisConfig(handshake_timeout_s=0)
    with pytest.raises(ValueError, match="expiry_warning_days"):
        TlsAnalysisConfig(expiry_warning_days=366)
    with pytest.raises(ValueError, match="fallback_scan must be a boolean"):
        TlsAnalysisConfig(fallback_scan=cast(bool, "yes"))


def _http_url(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    status_code: int = 200,
    content_type: str | None = "text/html; charset=utf-8",
    in_scope: bool = True,
) -> Asset:
    attributes: dict[str, object] = {"source": "active.http", "status_code": status_code}
    if content_type is not None:
        attributes["content_type"] = content_type
    if headers is not None:
        attributes["headers"] = headers
    return Asset.create(AssetKind.URL, url, in_scope=in_scope, attributes=attributes)


async def test_header_analysis_consumes_http_url_assets() -> None:
    known = (
        _http_url(
            "https://example.com/",
            headers={
                "server": "nginx/1.24.0",
                "x-powered-by": "PHP/8.2",
                "x-content-type-options": "sniff",
                "x-frame-options": "ALLOW-FROM https://partner.invalid/",
                "strict-transport-security": "max-age=0",
                "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'",
            },
        ),
        _http_url(
            "http://example.com/",
            headers={"content-type": "text/html"},
            content_type="text/html",
        ),
        _http_url(
            "https://outside.example.net/",
            headers={"server": "apache"},
            in_scope=False,
        ),
    )

    result = await ActiveHeadersModule().run(
        _context(FakeTcp(), known_assets=known),
        HeaderAnalysisConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert result.metrics["urls_considered"] == 2
    assert result.metrics["analysed"] == 2
    assert result.metrics["with_disclosures"] == 1
    assert result.metrics["errors"] == 0
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {"https://example.com/", "http://example.com/"}
    https = assets["https://example.com/"]
    assert https.kind is AssetKind.URL
    assert https.attributes["source"] == "active.headers"
    assert https.attributes["security_headers"] == {
        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'",
        "strict-transport-security": "max-age=0",
        "x-content-type-options": "sniff",
        "x-frame-options": "ALLOW-FROM https://partner.invalid/",
    }
    assert set(https.attributes["missing_security_headers"]) == {
        "permissions-policy",
        "referrer-policy",
    }
    assert set(https.attributes["weak_security_headers"]) == {
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    }
    assert https.attributes["disclosures"] == ["server", "x-powered-by"]
    assert https.attributes["status_code"] == 200
    assert https.attributes["content_type"] == "text/html; charset=utf-8"
    assert "https://example.com/" not in {
        asset.value for asset in result.assets if not asset.in_scope
    }

    types = {finding.type for finding in result.findings}
    assert types == {
        "active.headers",
        "active.headers.disclosure",
        "active.headers.missing",
        "active.headers.weak",
    }
    missing = [finding for finding in result.findings if finding.type == "active.headers.missing"]
    assert {finding.evidence["header"] for finding in missing} == {
        "content-security-policy",
        "permissions-policy",
        "referrer-policy",
        "x-content-type-options",
        "x-frame-options",
    }
    weak = [finding for finding in result.findings if finding.type == "active.headers.weak"]
    assert {finding.evidence["header"] for finding in weak} == {
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    }
    disclosure = next(
        finding for finding in result.findings if finding.type == "active.headers.disclosure"
    )
    assert disclosure.evidence["headers"] == ["server", "x-powered-by"]
    assert disclosure.evidence["responses"] == 1


async def test_header_analysis_accepts_strong_https_headers() -> None:
    known = (
        _http_url(
            "https://example.com/",
            headers={
                "strict-transport-security": "max-age=63072000; includeSubDomains",
                "content-security-policy": "default-src 'self'; object-src 'none'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "geolocation=()",
            },
        ),
    )

    result = await ActiveHeadersModule().run(
        _context(FakeTcp(), known_assets=known),
        HeaderAnalysisConfig(),
    )

    assert result.metrics["missing"] == 0
    assert result.metrics["weak"] == 0
    assert [finding.type for finding in result.findings] == ["active.headers"]
    assert result.notes == ("no baseline header gaps were found in the collected responses",)
    assert result.assets[0].attributes["missing_security_headers"] == []
    assert result.assets[0].attributes["weak_security_headers"] == []
    assert "permissions-policy" in result.assets[0].attributes["security_headers"]


async def test_header_analysis_skips_without_url_assets() -> None:
    result = await ActiveHeadersModule().run(
        _context(FakeTcp()),
        HeaderAnalysisConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "no in-scope URL assets" in result.notes[0]


async def test_header_analysis_skips_when_urls_lack_headers() -> None:
    known = (_http_url("https://example.com/", headers=None),)

    result = await ActiveHeadersModule().run(
        _context(FakeTcp(), known_assets=known),
        HeaderAnalysisConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert result.metrics == {}
    assert "did not include response headers" in result.notes[0]


async def test_header_analysis_ignores_unrelated_hosts_and_limits_urls() -> None:
    known = (
        _http_url("https://app0.example.com/", headers={"server": "nginx"}),
        _http_url("https://app1.example.com/", headers={"server": "nginx"}),
        _http_url("https://app2.example.com/", headers={"server": "nginx"}),
        _http_url("https://elsewhere.invalid/", headers={"server": "nginx"}),
    )

    result = await ActiveHeadersModule().run(
        _context(FakeTcp(), known_assets=known),
        HeaderAnalysisConfig(max_urls=2),
    )

    assert result.metrics["urls_considered"] == 2
    assert result.metrics["analysed"] == 2
    assert {asset.value for asset in result.assets} == {
        "https://app0.example.com/",
        "https://app1.example.com/",
    }


async def test_header_analysis_skips_headerless_urls_without_consuming_budget() -> None:
    known = (
        _http_url("https://a.example.com/", headers=None),
        _http_url("https://b.example.com/", headers={"server": "nginx"}),
    )

    result = await ActiveHeadersModule().run(
        _context(FakeTcp(), known_assets=known),
        HeaderAnalysisConfig(max_urls=1),
    )

    assert result.status is ModuleStatus.OK
    assert result.metrics["analysed"] == 1
    assert {asset.value for asset in result.assets} == {"https://b.example.com/"}


async def test_header_analysis_honours_policy_toggles() -> None:
    known = (
        _http_url(
            "https://example.com/",
            headers={"content-security-policy": "default-src 'unsafe-inline'"},
        ),
    )

    result = await ActiveHeadersModule().run(
        _context(FakeTcp(), known_assets=known),
        HeaderAnalysisConfig(check_csp=False, check_hsts=False, flag_inline_csp=False),
    )

    assert result.metrics["missing"] == 4
    assert result.metrics["weak"] == 0


def test_header_analysis_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_urls"):
        HeaderAnalysisConfig(max_urls=0)
    with pytest.raises(ValueError, match="max_urls"):
        HeaderAnalysisConfig(max_urls=1001)
    with pytest.raises(ValueError, match="check_csp must be a boolean"):
        HeaderAnalysisConfig(check_csp=cast(bool, "yes"))
    with pytest.raises(ValueError, match="check_hsts must be a boolean"):
        HeaderAnalysisConfig(check_hsts=cast(bool, 1))
    with pytest.raises(ValueError, match="flag_inline_csp must be a boolean"):
        HeaderAnalysisConfig(flag_inline_csp=cast(bool, "no"))


async def test_tech_fingerprints_headers_html_and_generator() -> None:
    content = (
        b"<html><head>"
        b'<meta name="generator" content="WordPress 6.4.2">'
        b'<link rel="stylesheet" href="/wp-content/themes/x/style.css">'
        b'<script src="/_next/static/chunks/app.js"></script>'
        b'<script src="/jquery.min.js"></script>'
        b"</head></html>"
    )
    http = FakeHttp(
        {
            "https://example.com/": HttpResult(
                url="https://example.com/",
                status_code=200,
                headers={
                    "server": "nginx/1.24.0",
                    "x-powered-by": "PHP/8.2",
                    "content-type": "text/html; charset=utf-8",
                },
                content=content,
            )
        }
    )

    result = await ActiveTechModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        TechFingerprintConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [("GET", "https://example.com/", 3)]
    assets = {asset.normalized: asset for asset in result.assets}
    assert set(assets) == {"nginx", "php", "wordpress", "next.js", "jquery"}
    wordpress = assets["wordpress"]
    assert wordpress.kind is AssetKind.TECHNOLOGY
    assert wordpress.attributes["category"] == "cms"
    assert wordpress.attributes["sources"] == ["html", "meta"]
    assert wordpress.attributes["versions"] == ["6.4.2"]
    assert wordpress.attributes["hosts"] == ["example.com"]
    assert assets["nginx"].attributes["versions"] == ["1.24.0"]
    assert assets["php"].attributes["category"] == "language"
    assert result.metrics["urls"] == 1
    assert result.metrics["fetched"] == 1
    assert result.metrics["technologies"] == 5
    assert result.findings[0].type == "active.tech"
    assert result.findings[0].evidence["responses"] == 1


async def test_tech_uses_stored_headers_without_fetching() -> None:
    http = FakeHttp()
    known = (
        _http_url(
            "https://example.com/",
            headers={"server": "nginx/1.24.0", "x-powered-by": "Express"},
        ),
    )

    result = await ActiveTechModule().run(
        _context(FakeTcp(), known_assets=known, http=http),
        TechFingerprintConfig(fetch_html=False),
    )

    assert http.calls == []
    assets = {asset.normalized: asset for asset in result.assets}
    assert set(assets) == {"nginx", "express"}
    assert assets["express"].attributes["sources"] == ["header"]
    assert result.metrics["fetched"] == 1


async def test_tech_ignores_html_markers_for_non_html_responses() -> None:
    http = FakeHttp(
        {
            "https://example.com/data": HttpResult(
                url="https://example.com/data",
                status_code=200,
                headers={
                    "server": "nginx",
                    "content-type": "application/json",
                },
                content=b'<meta name="generator" content="WordPress 6.4">',
            )
        }
    )

    result = await ActiveTechModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/data", content_type=None),),
            http=http,
        ),
        TechFingerprintConfig(),
    )

    assert {asset.normalized for asset in result.assets} == {"nginx"}


async def test_tech_reports_scope_violations_as_errors() -> None:
    http = FakeHttp(
        failures={
            "https://example.com/": ScopeViolation(
                "redirect escaped scope",
                target="http://elsewhere.invalid/",
            )
        }
    )

    result = await ActiveTechModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        TechFingerprintConfig(),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert [error.code for error in result.errors] == ["scope.denied"]
    assert result.metrics["errors"] == 1
    assert result.metrics["failed"] == 0
    assert result.assets == ()


async def test_tech_counts_network_failures_without_failing_the_module() -> None:
    http = FakeHttp(failures={"https://example.com/": NetworkError("connection refused")})

    result = await ActiveTechModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        TechFingerprintConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert result.metrics["failed"] == 1
    assert result.metrics["fetched"] == 0
    assert result.assets == ()
    assert any("failed before a response" in note for note in result.notes)


async def test_tech_falls_back_to_direct_host_probing() -> None:
    content = b"<html><body><div data-reactroot></div></body></html>"
    http = FakeHttp(
        {
            "https://example.com/": HttpResult(
                url="https://example.com/",
                status_code=200,
                headers={"content-type": "text/html"},
                content=content,
            ),
            "http://example.com/": HttpResult(
                url="http://example.com/",
                status_code=200,
                headers={"content-type": "text/html"},
            ),
        }
    )

    result = await ActiveTechModule().run(
        _context(FakeTcp(), http=http),
        TechFingerprintConfig(max_urls=2),
    )

    assert http.calls == [
        ("GET", "https://example.com/", 3),
        ("GET", "http://example.com/", 3),
    ]
    assert {asset.normalized for asset in result.assets} == {"react"}
    assert "probing hosts directly" in result.notes[0]


async def test_tech_skips_without_fetch_or_stored_headers() -> None:
    http = FakeHttp()

    result = await ActiveTechModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        TechFingerprintConfig(fetch_html=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert http.calls == []
    assert "fetch_html is disabled" in result.notes[0]


def test_tech_fingerprint_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_urls"):
        TechFingerprintConfig(max_urls=0)
    with pytest.raises(ValueError, match="concurrency"):
        TechFingerprintConfig(concurrency=51)
    with pytest.raises(ValueError, match="max_redirects"):
        TechFingerprintConfig(max_redirects=11)
    with pytest.raises(ValueError, match="fetch_html must be a boolean"):
        TechFingerprintConfig(fetch_html=cast(bool, "yes"))
    with pytest.raises(ValueError, match="max_technologies"):
        TechFingerprintConfig(max_technologies=0)


async def test_method_checks_probe_options_and_report_advertised() -> None:
    scope = make_scope(domains=("example.com",), methods=("GET", "HEAD", "OPTIONS"))
    http = FakeHttp(
        {
            "https://example.com/": HttpResult(
                url="https://example.com/",
                status_code=204,
                headers={"allow": "GET, HEAD, OPTIONS, PUT, TRACE"},
            )
        }
    )

    result = await ActiveMethodsModule().run(
        _context(
            FakeTcp(),
            scope=scope,
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        MethodCheckConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [("OPTIONS", "https://example.com/", 0)]
    asset = result.assets[0]
    assert asset.kind is AssetKind.URL
    assert asset.normalized == "https://example.com/"
    assert asset.attributes["method_status"] == {"OPTIONS": 204}
    assert asset.attributes["advertised_methods"] == ["GET", "HEAD", "OPTIONS", "PUT", "TRACE"]
    assert [finding.type for finding in result.findings] == [
        "active.methods",
        "active.methods.risky",
    ]
    assert result.findings[1].evidence["urls"] == {"https://example.com/": ["PUT", "TRACE"]}
    assert result.metrics["probes"] == 1
    assert result.metrics["advertised"] == 1
    assert result.metrics["risky"] == 1


async def test_method_checks_only_send_scope_allowed_methods() -> None:
    scope = make_scope(domains=("example.com",), methods=("HEAD",))
    http = FakeHttp()

    result = await ActiveMethodsModule().run(
        _context(
            FakeTcp(),
            scope=scope,
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        MethodCheckConfig(methods=("OPTIONS", "HEAD")),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [("HEAD", "https://example.com/", 0)]
    assert result.metrics["methods"] == 1
    assert any("filtered by scope" in note for note in result.notes)


async def test_method_checks_skip_when_scope_allows_no_configured_method() -> None:
    http = FakeHttp()

    result = await ActiveMethodsModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        MethodCheckConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert http.calls == []
    assert "allowed methods: GET, HEAD" in result.notes[0]


async def test_method_checks_treat_redirect_limit_as_an_outcome() -> None:
    scope = make_scope(domains=("example.com",), methods=("GET", "HEAD", "OPTIONS"))
    http = FakeHttp(
        failures={
            "https://example.com/": ScopeViolation(
                "redirect limit of 0 exceeded",
                target="https://example.com/",
                reason=DenialReason.REDIRECT_LIMIT.value,
            )
        }
    )

    result = await ActiveMethodsModule().run(
        _context(
            FakeTcp(),
            scope=scope,
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        MethodCheckConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert result.errors == ()
    assert result.metrics["redirected"] == 1
    assert result.assets[0].attributes["method_redirects"] == ["OPTIONS"]
    assert "redirect was not followed" in " ".join(result.notes)


async def test_method_checks_report_scope_violations_as_errors() -> None:
    scope = make_scope(domains=("example.com",), methods=("GET", "HEAD", "OPTIONS"))
    http = FakeHttp(
        failures={
            "https://example.com/": ScopeViolation(
                "redirect escaped scope",
                target="https://elsewhere.invalid/",
            )
        }
    )

    result = await ActiveMethodsModule().run(
        _context(
            FakeTcp(),
            scope=scope,
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        MethodCheckConfig(),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert [error.code for error in result.errors] == ["scope.denied"]
    assert result.metrics["errors"] == 1
    assert result.metrics["failed"] == 0


async def test_method_checks_count_network_failures_without_failing() -> None:
    scope = make_scope(domains=("example.com",), methods=("GET", "HEAD", "OPTIONS"))
    http = FakeHttp(failures={"https://example.com/": NetworkError("connection refused")})

    result = await ActiveMethodsModule().run(
        _context(
            FakeTcp(),
            scope=scope,
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        MethodCheckConfig(),
    )

    assert result.status is ModuleStatus.OK
    assert result.metrics["failed"] == 1
    assert result.assets[0].attributes["method_failures"] == ["OPTIONS"]
    assert "failed before a response" in " ".join(result.notes)


async def test_method_checks_fall_back_to_direct_host_probing() -> None:
    scope = make_scope(domains=("example.com",), methods=("GET", "HEAD", "OPTIONS"))
    http = FakeHttp()

    result = await ActiveMethodsModule().run(
        _context(FakeTcp(), scope=scope, http=http),
        MethodCheckConfig(max_urls=2),
    )

    assert http.calls == [
        ("OPTIONS", "https://example.com/", 0),
        ("OPTIONS", "http://example.com/", 0),
    ]
    assert "probing hosts directly" in result.notes[0]


def test_method_check_config_bounds() -> None:
    with pytest.raises(ValueError, match="methods must be a list"):
        MethodCheckConfig(methods=cast(tuple[str, ...], "OPTIONS"))
    with pytest.raises(ValueError, match="at least one method"):
        MethodCheckConfig(methods=())
    with pytest.raises(ValueError, match="unsupported method"):
        MethodCheckConfig(methods=("PUT",))
    with pytest.raises(ValueError, match="max_urls"):
        MethodCheckConfig(max_urls=0)
    with pytest.raises(ValueError, match="concurrency"):
        MethodCheckConfig(concurrency=51)
    with pytest.raises(ValueError, match="max_redirects"):
        MethodCheckConfig(max_redirects=11)


def _html_response(url: str, body: str) -> HttpResult:
    return HttpResult(
        url=url,
        status_code=200,
        headers={"content-type": "text/html; charset=utf-8"},
        content=body.encode(),
    )


async def test_crawl_follows_same_scope_links_to_the_depth_limit() -> None:
    http = FakeHttp(
        {
            "https://example.com/": _html_response(
                "https://example.com/",
                '<a href="/a">a</a><a href="/b">b</a>',
            ),
            "https://example.com/a": _html_response(
                "https://example.com/a",
                '<a href="/c">c</a>',
            ),
        }
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(max_pages=10, max_depth=1, respect_robots=False, use_sitemaps=False),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [
        ("GET", "https://example.com/", 2),
        ("GET", "https://example.com/a", 2),
        ("GET", "https://example.com/b", 2),
    ]
    assert {asset.normalized for asset in result.assets} == {
        "https://example.com/",
        "https://example.com/a",
        "https://example.com/b",
    }
    assert result.metrics["pages"] == 3
    assert result.metrics["discovered"] == 2
    assert result.metrics["truncated"] == 0.0
    assert result.findings[0].type == "active.crawl"


async def test_crawl_honours_zero_depth() -> None:
    http = FakeHttp(
        {
            "https://example.com/": _html_response(
                "https://example.com/",
                '<a href="/a">a</a>',
            )
        }
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(max_pages=10, max_depth=0, respect_robots=False, use_sitemaps=False),
    )

    assert http.calls == [("GET", "https://example.com/", 2)]
    assert result.metrics["pages"] == 1
    assert result.metrics["discovered"] == 0
    assert result.metrics["truncated"] == 0.0


async def test_screenshots_capture_in_scope_urls() -> None:
    http = FakeHttp()

    class FakeBrowser:
        async def screenshot(self, *args: Any, **kwargs: Any) -> bytes:
            return b"png-data"

        async def close(self) -> None:
            pass

    ctx = _context(FakeTcp(), http=http, browser=FakeBrowser())

    result = await ActiveScreenshotsModule().run(
        ctx,
        ScreenshotConfig(max_urls=1),
    )

    assert result.status is ModuleStatus.OK
    assert result.assets[0].kind is AssetKind.DOCUMENT
    assert "data:image/png;base64," in str(result.assets[0].attributes["data_base64"])
    assert result.findings[0].evidence["screenshots"][0]["url"] == "https://example.com/"


async def test_screenshots_consume_http_url_assets() -> None:
    class FakeBrowser:
        def __init__(self) -> None:
            self.urls: list[str] = []

        async def screenshot(self, url: str, **kwargs: Any) -> bytes:
            self.urls.append(url)
            return b"png-data"

        async def close(self) -> None:
            pass

    browser = FakeBrowser()
    url_asset = Asset.create(AssetKind.URL, "https://example.com/login")
    ctx = _context(FakeTcp(), http=FakeHttp(), browser=browser, known_assets=(url_asset,))

    result = await ActiveScreenshotsModule().run(ctx, ScreenshotConfig())

    assert result.status is ModuleStatus.OK
    assert browser.urls == ["https://example.com/login"]
    assert result.assets[0].value == "https://example.com/login"
    assert result.assets[0].attributes["bytes"] == len(b"png-data")


async def test_screenshots_skip_when_browser_is_unavailable() -> None:
    result = await ActiveScreenshotsModule().run(
        _context(FakeTcp(), http=FakeHttp()),
        ScreenshotConfig(max_urls=1),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "Playwright" in (result.notes[0] if result.notes else "")


def test_build_browser_disabled_returns_noop() -> None:
    assert isinstance(build_browser(enabled=False), NoBrowser)


def test_screenshot_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_urls"):
        ScreenshotConfig(max_urls=0)
    with pytest.raises(ValueError, match="concurrency"):
        ScreenshotConfig(concurrency=0)
    with pytest.raises(ValueError, match="timeout_s"):
        ScreenshotConfig(timeout_s=0.5)
    with pytest.raises(ValueError, match="width"):
        ScreenshotConfig(width=300)
    with pytest.raises(ValueError, match="height"):
        ScreenshotConfig(height=200)
    with pytest.raises(ValueError, match="wait_for_load must be a boolean"):
        ScreenshotConfig(wait_for_load=cast(bool, "yes"))


async def test_crawl_respects_robots_and_seeds_from_sitemaps() -> None:
    http = FakeHttp(
        {
            "https://example.com/robots.txt": HttpResult(
                url="https://example.com/robots.txt",
                status_code=200,
                headers={"content-type": "text/plain"},
                content=(
                    b"User-agent: *\n"
                    b"Disallow: /private\n"
                    b"Allow: /private/public\n"
                    b"Sitemap: https://example.com/sitemap.xml\n"
                ),
            ),
            "https://example.com/sitemap.xml": HttpResult(
                url="https://example.com/sitemap.xml",
                status_code=200,
                headers={"content-type": "application/xml"},
                content=b"<urlset><url><loc>https://example.com/from-map</loc></url></urlset>",
            ),
            "https://example.com/": _html_response(
                "https://example.com/",
                (
                    '<a href="/private/page">hidden</a>'
                    '<a href="/private/public">allowed</a>'
                    '<a href="/public">public</a>'
                ),
            ),
        }
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(max_pages=10, max_depth=1, max_sitemaps=1),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [
        ("GET", "https://example.com/robots.txt", 1),
        ("GET", "https://example.com/sitemap.xml", 1),
        ("GET", "https://example.com/", 2),
        ("GET", "https://example.com/from-map", 2),
        ("GET", "https://example.com/private/public", 2),
        ("GET", "https://example.com/public", 2),
    ]
    assert result.metrics["robots_blocked"] == 1
    assert result.metrics["sitemaps"] == 1
    assert {asset.normalized for asset in result.assets} == {
        "https://example.com/",
        "https://example.com/from-map",
        "https://example.com/private/public",
        "https://example.com/public",
    }


async def test_crawl_skips_out_of_scope_links_without_requesting_them() -> None:
    http = FakeHttp(
        {
            "https://example.com/": _html_response(
                "https://example.com/",
                '<a href="https://elsewhere.invalid/x">offsite</a>',
            )
        }
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(max_pages=10, max_depth=1, respect_robots=False, use_sitemaps=False),
    )

    assert http.calls == [("GET", "https://example.com/", 2)]
    assert result.metrics["out_of_scope"] == 1
    assert result.metrics["discovered"] == 0


async def test_crawl_ignores_links_in_non_html_responses() -> None:
    http = FakeHttp(
        {
            "https://example.com/": HttpResult(
                url="https://example.com/",
                status_code=200,
                headers={"content-type": "application/json"},
                content=b'{"link": "<a href=\\"/a\\">a</a>"}',
            )
        }
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(max_pages=10, max_depth=2, respect_robots=False, use_sitemaps=False),
    )

    assert http.calls == [("GET", "https://example.com/", 2)]
    assert result.metrics["discovered"] == 0


async def test_crawl_treats_unavailable_robots_as_allow_all() -> None:
    http = FakeHttp(
        {
            "https://example.com/": _html_response("https://example.com/", ""),
        },
        failures={"https://example.com/robots.txt": NetworkError("connection refused")},
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(respect_robots=True, use_sitemaps=False),
    )

    assert result.status is ModuleStatus.OK
    assert http.calls == [
        ("GET", "https://example.com/robots.txt", 1),
        ("GET", "https://example.com/", 2),
    ]
    assert "robots.txt was unavailable" in " ".join(result.notes)


async def test_crawl_uses_sitemap_fallback_when_robots_declares_none() -> None:
    http = FakeHttp(
        {
            "https://example.com/robots.txt": HttpResult(
                url="https://example.com/robots.txt",
                status_code=200,
                headers={"content-type": "text/plain"},
                content=b"User-agent: *\nDisallow:\n",
            ),
            "https://example.com/sitemap.xml": HttpResult(
                url="https://example.com/sitemap.xml",
                status_code=200,
                headers={"content-type": "application/xml"},
                content=b"<urlset><url><loc>https://example.com/from-map</loc></url></urlset>",
            ),
            "https://example.com/": _html_response("https://example.com/", ""),
        }
    )

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(max_pages=5, max_depth=0, max_sitemaps=1),
    )

    assert {asset.normalized for asset in result.assets} == {
        "https://example.com/",
        "https://example.com/from-map",
    }


async def test_crawl_skips_when_get_is_not_allowed() -> None:
    http = FakeHttp()
    scope = make_scope(domains=("example.com",), methods=("HEAD",))

    result = await ActiveCrawlModule().run(
        _context(
            FakeTcp(),
            scope=scope,
            known_assets=(_http_url("https://example.com/"),),
            http=http,
        ),
        CrawlConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert http.calls == []
    assert "does not allow GET" in result.notes[0]


def test_crawl_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_pages"):
        CrawlConfig(max_pages=0)
    with pytest.raises(ValueError, match="max_depth"):
        CrawlConfig(max_depth=6)
    with pytest.raises(ValueError, match="concurrency"):
        CrawlConfig(concurrency=33)
    with pytest.raises(ValueError, match="max_links_per_page"):
        CrawlConfig(max_links_per_page=0)
    with pytest.raises(ValueError, match="max_redirects"):
        CrawlConfig(max_redirects=11)
    with pytest.raises(ValueError, match="respect_robots must be a boolean"):
        CrawlConfig(respect_robots=cast(bool, "yes"))
    with pytest.raises(ValueError, match="use_sitemaps must be a boolean"):
        CrawlConfig(use_sitemaps=cast(bool, 1))
    with pytest.raises(ValueError, match="max_sitemaps"):
        CrawlConfig(max_sitemaps=11)
