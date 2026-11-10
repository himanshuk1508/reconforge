"""Active reconnaissance: bounded TCP connect scanning and port scope checks."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ScanCancelled
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.active import ports as active_ports
from reconforge.modules.active.ports import ActivePortsModule, PortScanConfig
from reconforge.net.client import ScopedHttpClient
from reconforge.net.ports import TcpConnector, TcpProbe, TcpState
from reconforge.net.ratelimit import HostRateLimiter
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
) -> ExecutionContext:
    guard, resolver = make_guard(
        scope or make_scope(domains=("example.com",)),
        records or {"example.com": ["93.184.216.34"]},
    )
    return ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=cast(AddressResolver, resolver),
        cancel=cancel or CancellationToken(),
        logger=logging.getLogger("test.active"),
        target=target,
        tcp=cast(TcpConnector, tcp),
        limiter=cast(HostRateLimiter, limiter or RecordingLimiter()),
        known_assets=known_assets,
    )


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

    monkeypatch.setattr(active_ports.asyncio, "open_connection", fake_open)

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

    monkeypatch.setattr(active_ports.asyncio, "open_connection", refuse)
    refused = await TcpConnector().connect("93.184.216.34", 80, timeout_s=1.0)
    assert refused.state is TcpState.CLOSED

    async def timeout(address: str, port: int) -> tuple[object, _FakeWriter]:
        raise TimeoutError

    monkeypatch.setattr(active_ports.asyncio, "open_connection", timeout)
    timed_out = await TcpConnector().connect("93.184.216.34", 80, timeout_s=1.0)
    assert timed_out.state is TcpState.TIMEOUT

    async def unreachable(address: str, port: int) -> tuple[object, _FakeWriter]:
        raise OSError("network unreachable")

    monkeypatch.setattr(active_ports.asyncio, "open_connection", unreachable)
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
