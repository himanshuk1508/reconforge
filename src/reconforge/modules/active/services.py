"""Conservative TCP service identification for authorized targets.

The module prefers `service` assets emitted by `active.ports`; when none are
available it performs its own bounded connect scan. Open ports are mapped to
service names, web ports receive a single scoped ``HEAD`` request, and TLS ports
receive a handshake-only inspection. It never prompts for banners, sends
application payloads, or runs protocol-specific probes.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import (
    DEFAULT_PORTS,
    allowed_ports,
    candidate_hosts,
    normalize_ports,
    probe_ports,
    resolve_hosts,
)
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_target,
    scope_allows_host,
)
from reconforge.net.ports import TcpState
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.net.tls import TlsProbe
from reconforge.scope.models import ip_literal

SERVICE_BY_PORT: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    27017: "mongodb",
}
HTTP_PORTS: dict[int, str] = {80: "http", 443: "https", 8080: "http", 8443: "https"}
TLS_PORTS = frozenset({443, 465, 636, 990, 993, 995, 8443})


@dataclass(frozen=True, slots=True)
class ServiceDetectConfig:
    """Bounds for service identification and its optional fallback scan."""

    ports: tuple[int, ...] = DEFAULT_PORTS
    max_hosts: int = 50
    max_addresses: int = 4
    concurrency: int = 10
    connect_timeout_s: float = 2.0
    tls_timeout_s: float = 5.0
    probe_tls: bool = True
    probe_http: bool = True
    fallback_scan: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "ports", normalize_ports(self.ports))
        if not 1 <= self.max_hosts <= 1000:
            raise ValueError("max_hosts must be between 1 and 1000")
        if not 1 <= self.max_addresses <= 32:
            raise ValueError("max_addresses must be between 1 and 32")
        if not 1 <= self.concurrency <= 50:
            raise ValueError("concurrency must be between 1 and 50")
        if not 0.1 <= self.connect_timeout_s <= 10.0:
            raise ValueError("connect_timeout_s must be between 0.1 and 10")
        if not 0.5 <= self.tls_timeout_s <= 15.0:
            raise ValueError("tls_timeout_s must be between 0.5 and 15")
        for name in ("probe_tls", "probe_http", "fallback_scan"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")


@dataclass(frozen=True, slots=True)
class _Candidate:
    host: str
    port: int
    address: str
    source: str


@dataclass(frozen=True, slots=True)
class _Identified:
    candidate: _Candidate
    service: str
    http_scheme: str | None = None
    http_status: int | None = None
    http_server: str | None = None
    tls_detected: bool = False
    tls_trusted: bool = False
    tls_protocol: str | None = None
    tls_cipher: str | None = None
    tls_not_after: str | None = None
    tls_sans: tuple[str, ...] = ()


class ActiveServicesModule(BaseModule[ServiceDetectConfig]):
    name = "Active service identification"
    slug = "active.services"
    description = "Identify services on open TCP ports without intrusive probes."
    category = ModuleCategory.ACTIVE
    config_type = ServiceDetectConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.ports",)

    async def run(self, ctx: ExecutionContext, config: ServiceDetectConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        errors: list[ModuleError] = []
        candidates, known_count = _known_service_candidates(ctx, target, config.max_hosts)
        metrics: dict[str, float] = {
            "hosts": len({candidate.host for candidate in candidates}),
            "candidates": len(candidates),
            "known_service_assets": known_count,
            "scope_filtered_ports": 0,
        }

        notes: list[str] = []
        if not candidates and config.fallback_scan:
            candidates, scan_metrics, errors = await _fallback_candidates(ctx, target, config)
            metrics.update(scan_metrics)
            notes.append("no port-scan assets were available; ran the fallback connect scan")
        elif not candidates:
            metrics.update({"hosts": 0, "attempts": 0, "open": 0})
            notes.append("no port-scan assets were available and the fallback scan is disabled")

        executable: list[_Candidate] = []
        filtered = 0
        for candidate in candidates:
            try:
                ctx.scope.require_port(candidate.port)
            except ReconForgeError:
                filtered += 1
                continue
            executable.append(candidate)
        metrics["scope_filtered_ports"] = filtered
        metrics["candidates"] = len(executable)

        if not executable:
            notes.append("no in-scope services were available to identify")
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=errors,
                metrics=metrics,
                notes=tuple(notes),
            )

        ctx.check_cancelled()
        semaphore = asyncio.Semaphore(config.concurrency)
        limiter = ctx.limiter or HostRateLimiter(
            ctx.config.rate_limit.global_rps,
            ctx.config.rate_limit.per_host_rps,
            burst=ctx.config.rate_limit.burst,
        )

        async def identify(candidate: _Candidate) -> _Identified | None:
            async with semaphore:
                ctx.check_cancelled()
                try:
                    addresses = await ctx.scope.require_host(candidate.address)
                except ReconForgeError as exc:
                    errors.append(module_error(self.slug, exc))
                    return None
                address = str(addresses[0]) if addresses else candidate.address
                identified = _Identified(candidate=candidate, service=_service_name(candidate.port))

                if config.probe_http and candidate.port in HTTP_PORTS:
                    scheme = HTTP_PORTS[candidate.port]
                    url = f"{scheme}://{_authority(candidate.host)}:{candidate.port}/"
                    try:
                        response = await ctx.http.request("HEAD", url, max_redirects=0)
                    except ReconForgeError:
                        pass
                    else:
                        identified = _with_http(
                            identified, response.status_code, response.header("server")
                        )

                if config.probe_tls and candidate.port in TLS_PORTS:
                    await limiter.acquire(candidate.host)
                    probe = await ctx.tls.inspect(
                        address,
                        candidate.port,
                        server_hostname=candidate.host,
                        timeout_s=config.tls_timeout_s,
                    )
                    if probe.detected:
                        identified = _with_tls(identified, probe)
                return identified

        outcomes = await asyncio.gather(*(identify(item) for item in executable))
        identified_services = [item for item in outcomes if item is not None]

        assets: list[Asset] = []
        for item in identified_services:
            asset = _service_asset(ctx, item)
            if asset is not None:
                assets.append(asset)

        identified_count = sum(1 for item in identified_services if item.service != "unknown")
        tls_count = sum(1 for item in identified_services if item.tls_detected)
        http_count = sum(1 for item in identified_services if item.http_status is not None)
        metrics.update(
            {
                "identified": identified_count,
                "unknown": len(identified_services) - identified_count,
                "tls": tls_count,
                "http": http_count,
                "errors": len(errors),
            }
        )
        if errors:
            notes.append("one or more services could not be validated")
        if not identified_services:
            notes.append("no open TCP services were identified")

        findings: list[Finding] = []
        if identified_services:
            findings.append(
                _summary_finding(
                    target,
                    identified_services,
                    confidence=Confidence.HIGH if identified_count else Confidence.LOW,
                )
            )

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


async def _fallback_candidates(
    ctx: ExecutionContext,
    target: str,
    config: ServiceDetectConfig,
) -> tuple[list[_Candidate], dict[str, float], list[ModuleError]]:
    hosts = candidate_hosts(ctx, target, config.max_hosts)
    ports, scope_filtered = allowed_ports(ctx, config.ports)
    if not ports:
        return (
            [],
            {
                "hosts": len(hosts),
                "hosts_resolved": 0,
                "ports": 0,
                "scope_filtered_ports": scope_filtered,
                "attempts": 0,
                "open": 0,
            },
            [],
        )

    resolved, errors = await resolve_hosts(
        ctx,
        hosts,
        module="active.services",
        max_addresses=config.max_addresses,
        concurrency=config.concurrency,
    )
    calls = await probe_ports(
        ctx,
        resolved,
        ports,
        concurrency=config.concurrency,
        timeout_s=config.connect_timeout_s,
    )
    candidates: list[_Candidate] = []
    seen: set[tuple[str, int]] = set()
    for host, port, probe in calls:
        if probe.state is not TcpState.OPEN or (host, port) in seen:
            continue
        seen.add((host, port))
        candidates.append(_Candidate(host, port, probe.address, "active.services"))
    return (
        candidates,
        {
            "hosts": len(hosts),
            "hosts_resolved": len(resolved),
            "ports": len(ports),
            "scope_filtered_ports": scope_filtered,
            "attempts": len(calls),
            "open": len(candidates),
        },
        errors,
    )


def _known_service_candidates(
    ctx: ExecutionContext,
    target: str,
    max_hosts: int,
) -> tuple[list[_Candidate], int]:
    ip_target = ip_literal(target) is not None
    selected: dict[tuple[str, int], _Candidate] = {}
    hosts: set[str] = set()
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.SERVICE or not asset.in_scope:
            continue
        host = asset.attributes.get("host")
        port = asset.attributes.get("port")
        address = asset.attributes.get("address")
        if not isinstance(host, str) or not host:
            continue
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        if not isinstance(address, str) or not address:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        if host not in hosts and len(hosts) >= max_hosts:
            continue
        if (host, port) in selected:
            continue
        hosts.add(host)
        source = asset.attributes.get("source")
        selected[(host, port)] = _Candidate(
            host,
            port,
            address,
            source if isinstance(source, str) else "active.ports",
        )
    return list(selected.values()), len(selected)


def _service_name(port: int) -> str:
    return SERVICE_BY_PORT.get(port, "unknown")


def _authority(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _with_http(identified: _Identified, status: int, server: str | None) -> _Identified:
    return _Identified(
        candidate=identified.candidate,
        service=identified.service,
        http_scheme=HTTP_PORTS.get(identified.candidate.port),
        http_status=status,
        http_server=server[:256] if server else None,
    )


def _with_tls(identified: _Identified, probe: TlsProbe) -> _Identified:
    certificate = probe.certificate
    return _Identified(
        candidate=identified.candidate,
        service=identified.service,
        http_scheme=identified.http_scheme,
        http_status=identified.http_status,
        http_server=identified.http_server,
        tls_detected=probe.detected,
        tls_trusted=probe.trusted,
        tls_protocol=probe.protocol,
        tls_cipher=probe.cipher,
        tls_not_after=certificate.not_after if certificate else None,
        tls_sans=certificate.sans if certificate else (),
    )


def _service_asset(ctx: ExecutionContext, item: _Identified) -> Asset | None:
    candidate = item.candidate
    attributes: dict[str, object] = {
        "source": "active.services",
        "host": candidate.host,
        "port": candidate.port,
        "protocol": "tcp",
        "address": candidate.address,
        "service": item.service,
        "port_source": candidate.source,
    }
    if item.http_scheme:
        attributes["http_scheme"] = item.http_scheme
    if item.http_status is not None:
        attributes["http_status"] = item.http_status
    if item.http_server:
        attributes["http_server"] = item.http_server
    if item.tls_detected:
        attributes["tls"] = True
        attributes["tls_trusted"] = item.tls_trusted
        attributes["tls_protocol"] = item.tls_protocol
        attributes["tls_cipher"] = item.tls_cipher
        attributes["tls_not_after"] = item.tls_not_after
        attributes["tls_sans"] = list(item.tls_sans)
    try:
        return Asset.create(
            AssetKind.SERVICE,
            f"{candidate.host}:{candidate.port}/tcp",
            in_scope=scope_allows_host(ctx, candidate.host),
            attributes=attributes,
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    services: list[_Identified],
    *,
    confidence: Confidence,
) -> Finding:
    identified = [item for item in services if item.service != "unknown"]
    return Finding(
        module="active.services",
        type="active.services",
        title="TCP services identified",
        description=(
            f"{len(identified)} of {len(services)} open TCP service(s) were mapped "
            "to a known port-based service name."
        ),
        severity=Severity.INFO,
        confidence=confidence,
        asset_key=target,
        evidence={
            "services": len(services),
            "identified": len(identified),
            "sample": [
                {
                    "host": item.candidate.host,
                    "port": item.candidate.port,
                    "service": item.service,
                    "http_status": item.http_status,
                    "tls": item.tls_detected,
                }
                for item in services[:50]
            ],
        },
        tags=("active", "tcp", "services"),
    )


__all__ = [
    "HTTP_PORTS",
    "SERVICE_BY_PORT",
    "TLS_PORTS",
    "ActiveServicesModule",
    "ServiceDetectConfig",
]
