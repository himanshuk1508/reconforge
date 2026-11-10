"""Bounded TCP connect port scanning for authorized targets.

The module scans the scan target plus in-scope host assets discovered earlier.
Addresses are resolved and validated by the scope guard, then pinned for the
connection attempt. Every probe is rate-limited, cancellable, and sends no
application data.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_target,
    scope_allows_host,
)
from reconforge.net.ports import TcpProbe, TcpState
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.scope.models import ip_literal

_DEFAULT_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    465,
    587,
    993,
    995,
    1433,
    3306,
    3389,
    5432,
    6379,
    8080,
    8443,
    27017,
)
_HOST_KINDS = frozenset({AssetKind.DOMAIN, AssetKind.SUBDOMAIN, AssetKind.HOST, AssetKind.IP})


@dataclass(frozen=True, slots=True)
class PortScanConfig:
    """Bounded host, port, and connection settings for the connect scanner."""

    ports: tuple[int, ...] = _DEFAULT_PORTS
    max_hosts: int = 50
    max_addresses: int = 4
    concurrency: int = 20
    connect_timeout_s: float = 2.0

    def __post_init__(self) -> None:
        raw: object = self.ports
        if isinstance(raw, int) and not isinstance(raw, bool):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("ports must be a list of integers")
        normalized: list[int] = []
        for item in raw:
            if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
                raise ValueError("ports must contain integers between 1 and 65535")
            if item not in normalized:
                normalized.append(item)
        if not normalized:
            raise ValueError("ports must contain at least one port")
        if len(normalized) > 1024:
            raise ValueError("ports must contain at most 1024 entries")
        object.__setattr__(self, "ports", tuple(normalized))
        if not 1 <= self.max_hosts <= 1000:
            raise ValueError("max_hosts must be between 1 and 1000")
        if not 1 <= self.max_addresses <= 32:
            raise ValueError("max_addresses must be between 1 and 32")
        if not 1 <= self.concurrency <= 100:
            raise ValueError("concurrency must be between 1 and 100")
        if not 0.1 <= self.connect_timeout_s <= 10.0:
            raise ValueError("connect_timeout_s must be between 0.1 and 10")


@dataclass(frozen=True, slots=True)
class _OpenPort:
    host: str
    port: int
    probe: TcpProbe


class ActivePortsModule(BaseModule[PortScanConfig]):
    name = "Active TCP port scanner"
    slug = "active.ports"
    description = "Probe in-scope hosts for open TCP ports with a bounded connect scan."
    category = ModuleCategory.ACTIVE
    config_type = PortScanConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: PortScanConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        hosts = _candidate_hosts(ctx, target, config.max_hosts)
        allowed_ports, scope_filtered = _allowed_ports(ctx, config.ports)
        if not allowed_ports:
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=[],
                metrics={
                    "hosts": len(hosts),
                    "ports": 0,
                    "scope_filtered_ports": scope_filtered,
                    "attempts": 0,
                    "open": 0,
                },
                notes=("all configured ports were excluded by scope",),
            )

        ctx.check_cancelled()
        limiter = ctx.limiter or HostRateLimiter(
            ctx.config.rate_limit.global_rps,
            ctx.config.rate_limit.per_host_rps,
            burst=ctx.config.rate_limit.burst,
        )
        semaphore = asyncio.Semaphore(config.concurrency)
        errors: list[ModuleError] = []

        async def resolve(host: str) -> tuple[str, tuple[str, ...]]:
            async with semaphore:
                ctx.check_cancelled()
                try:
                    addresses = await ctx.scope.require_host(host)
                except ReconForgeError as exc:
                    errors.append(module_error(self.slug, exc))
                    return host, ()
                return host, tuple(str(address) for address in addresses[: config.max_addresses])

        resolved = await asyncio.gather(*(resolve(host) for host in hosts))
        resolved_hosts = {host: addresses for host, addresses in resolved if addresses}

        async def probe(host: str, address: str, port: int) -> tuple[str, int, TcpProbe]:
            async with semaphore:
                ctx.check_cancelled()
                await limiter.acquire(host)
                return (
                    host,
                    port,
                    await ctx.tcp.connect(
                        address,
                        port,
                        timeout_s=config.connect_timeout_s,
                    ),
                )

        calls = await asyncio.gather(
            *(
                probe(host, address, port)
                for host, addresses in resolved_hosts.items()
                for address in addresses
                for port in allowed_ports
            )
        )

        open_ports: dict[tuple[str, int], _OpenPort] = {}
        states = dict.fromkeys(TcpState, 0)
        for host, port, probe_result in calls:
            states[probe_result.state] += 1
            if probe_result.state is TcpState.OPEN:
                open_ports.setdefault((host, port), _OpenPort(host, port, probe_result))

        ordered_open = tuple(
            open_ports[key] for key in sorted(open_ports, key=lambda item: (item[0], item[1]))
        )
        assets: list[Asset] = []
        for entry in ordered_open:
            asset = _service_asset(ctx, entry)
            if asset is not None:
                assets.append(asset)

        notes: list[str] = []
        if scope_filtered:
            notes.append(f"{scope_filtered} port(s) were excluded by scope")
        if errors:
            notes.append("one or more hosts could not be resolved or validated")
        if states[TcpState.TIMEOUT]:
            notes.append(f"{states[TcpState.TIMEOUT]} probe(s) timed out")
        if not ordered_open:
            notes.append("no open TCP ports were found")

        findings: list[Finding] = []
        if ordered_open:
            findings.append(_summary_finding(target, len(hosts), len(resolved_hosts), ordered_open))
        metrics = {
            "hosts": len(hosts),
            "hosts_resolved": len(resolved_hosts),
            "ports": len(allowed_ports),
            "scope_filtered_ports": scope_filtered,
            "attempts": len(calls),
            "open": len(ordered_open),
            "closed": states[TcpState.CLOSED],
            "timeouts": states[TcpState.TIMEOUT],
            "probe_errors": states[TcpState.ERROR],
        }
        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=assets,
            findings=findings,
            errors=errors,
            metrics=metrics,
            notes=tuple(notes),
        )


def _candidate_hosts(ctx: ExecutionContext, target: str, limit: int) -> tuple[str, ...]:
    """Return the target plus earlier in-scope host assets inside its tree."""

    ip_target = ip_literal(target) is not None
    hosts = [target]
    seen = {target}
    for asset in sorted(ctx.known_assets, key=lambda item: (item.kind.value, item.normalized)):
        if len(hosts) >= limit:
            break
        if not asset.in_scope or asset.kind not in _HOST_KINDS:
            continue
        value = asset.normalized
        if value != target and (ip_target or not value.endswith(f".{target}")):
            continue
        if value in seen:
            continue
        seen.add(value)
        hosts.append(value)
    return tuple(hosts)


def _allowed_ports(ctx: ExecutionContext, ports: Iterable[int]) -> tuple[tuple[int, ...], int]:
    allowed: list[int] = []
    filtered = 0
    for port in ports:
        try:
            ctx.scope.require_port(port)
        except ScopeViolation:
            filtered += 1
            continue
        allowed.append(port)
    return tuple(allowed), filtered


def _service_asset(ctx: ExecutionContext, entry: _OpenPort) -> Asset | None:
    attributes = {
        "source": "active.ports",
        "host": entry.host,
        "port": entry.port,
        "protocol": "tcp",
        "address": entry.probe.address,
        "state": entry.probe.state.value,
        "elapsed_ms": entry.probe.elapsed_ms,
    }
    try:
        return Asset.create(
            AssetKind.SERVICE,
            f"{entry.host}:{entry.port}/tcp",
            in_scope=scope_allows_host(ctx, entry.host),
            attributes=attributes,
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    hosts: int,
    resolved_hosts: int,
    open_ports: tuple[_OpenPort, ...],
) -> Finding:
    return Finding(
        module="active.ports",
        type="active.ports",
        title="Open TCP ports discovered",
        description=(
            f"{len(open_ports)} open TCP port(s) across {resolved_hosts} host(s) "
            f"were found out of {hosts} candidate host(s)."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "hosts": hosts,
            "hosts_resolved": resolved_hosts,
            "open": len(open_ports),
            "sample": [
                {
                    "host": entry.host,
                    "port": entry.port,
                    "address": entry.probe.address,
                    "elapsed_ms": entry.probe.elapsed_ms,
                }
                for entry in open_ports[:50]
            ],
        },
        tags=("active", "tcp", "ports"),
    )


__all__ = ["ActivePortsModule", "PortScanConfig"]
