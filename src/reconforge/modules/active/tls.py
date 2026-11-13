"""TLS posture analysis for authorized targets.

The module prefers `service` assets that `active.services` already identified as
TLS; when none are available it performs a bounded connect scan over its own TLS
port list. Every endpoint is revalidated through the scope guard, then inspected
with a handshake-only probe that sends no application data. It records protocol,
cipher, ALPN, certificate metadata, chain fingerprints, and expiry state, and
reports untrusted, expired, expiring, and weak-protocol endpoints.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import (
    allowed_ports,
    candidate_hosts,
    normalize_ports,
    probe_ports,
    resolve_hosts,
)
from reconforge.modules.active.services import TLS_PORTS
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

FALLBACK_PORTS: tuple[int, ...] = tuple(sorted(TLS_PORTS))
WEAK_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})


@dataclass(frozen=True, slots=True)
class TlsAnalysisConfig:
    """Bounds for endpoint discovery, handshakes, and expiry warnings."""

    ports: tuple[int, ...] = FALLBACK_PORTS
    max_hosts: int = 50
    max_addresses: int = 4
    concurrency: int = 5
    connect_timeout_s: float = 2.0
    handshake_timeout_s: float = 5.0
    expiry_warning_days: int = 30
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
        if not 0.5 <= self.handshake_timeout_s <= 15.0:
            raise ValueError("handshake_timeout_s must be between 0.5 and 15")
        if not 0 <= self.expiry_warning_days <= 365:
            raise ValueError("expiry_warning_days must be between 0 and 365")
        if not isinstance(self.fallback_scan, bool):
            raise ValueError("fallback_scan must be a boolean")


@dataclass(frozen=True, slots=True)
class _Candidate:
    host: str
    port: int
    address: str
    source: str


@dataclass(frozen=True, slots=True)
class _Analyzed:
    candidate: _Candidate
    probe: TlsProbe
    days_remaining: int | None
    expired: bool
    expiring: bool
    weak_protocol: bool


class ActiveTlsModule(BaseModule[TlsAnalysisConfig]):
    name = "Active TLS analysis"
    slug = "active.tls"
    description = "Inspect TLS endpoints for certificate, protocol, and expiry metadata."
    category = ModuleCategory.ACTIVE
    config_type = TlsAnalysisConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.services",)

    async def run(self, ctx: ExecutionContext, config: TlsAnalysisConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        errors: list[ModuleError] = []
        candidates, known_count = _known_tls_candidates(ctx, target, config.max_hosts)
        metrics: dict[str, float] = {
            "hosts": len({candidate.host for candidate in candidates}),
            "candidates": len(candidates),
            "known_tls_services": known_count,
            "scope_filtered_ports": 0,
        }
        notes: list[str] = []

        if not candidates and config.fallback_scan:
            candidates, scan_metrics, errors = await _fallback_candidates(ctx, target, config)
            metrics.update(scan_metrics)
            notes.append("no TLS service assets were available; ran the fallback connect scan")
        elif not candidates:
            metrics.update({"hosts": 0, "attempts": 0, "open": 0})
            notes.append("no TLS service assets were available and the fallback scan is disabled")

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
            notes.append("no in-scope TLS endpoints were available to inspect")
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
        failed = 0

        async def analyze(candidate: _Candidate) -> _Analyzed | None:
            nonlocal failed
            async with semaphore:
                ctx.check_cancelled()
                try:
                    await ctx.scope.require_host(candidate.address)
                except ReconForgeError as exc:
                    errors.append(module_error(self.slug, exc))
                    return None
                await limiter.acquire(candidate.host)
                probe = await ctx.tls.inspect(
                    candidate.address,
                    candidate.port,
                    server_hostname=candidate.host,
                    timeout_s=config.handshake_timeout_s,
                )
                if probe.error is not None or not probe.detected:
                    failed += 1
                    return None
                return _analyzed(candidate, probe, config.expiry_warning_days)

        outcomes = await asyncio.gather(*(analyze(item) for item in executable))
        analyzed = [item for item in outcomes if item is not None]

        assets: dict[str, Asset] = {}
        for item in analyzed:
            service = _service_asset(ctx, item)
            if service is not None:
                assets[service.dedupe_key] = service
        for certificate in _certificate_assets(ctx, analyzed):
            assets[certificate.dedupe_key] = certificate

        untrusted = [item for item in analyzed if not item.probe.trusted]
        expired = [item for item in analyzed if item.expired]
        expiring = [item for item in analyzed if item.expiring]
        weak = [item for item in analyzed if item.weak_protocol]
        chained = [item for item in analyzed if item.probe.chain_sha256]

        metrics.update(
            {
                "probed": len(executable),
                "tls": len(analyzed),
                "trusted": len(analyzed) - len(untrusted),
                "untrusted": len(untrusted),
                "expired": len(expired),
                "expiring": len(expiring),
                "weak_protocol": len(weak),
                "chains": len(chained),
                "failed": failed,
                "errors": len(errors),
            }
        )
        if errors:
            notes.append("one or more endpoints could not be validated")
        if failed:
            notes.append(f"{failed} handshake(s) failed before TLS metadata was available")
        if not analyzed:
            notes.append("no TLS endpoint completed a handshake")

        findings: list[Finding] = []
        if analyzed:
            findings.append(_summary_finding(target, analyzed))
        if untrusted:
            findings.append(
                _issue_finding(
                    target,
                    "active.tls.untrusted",
                    "TLS certificate did not verify",
                    "The presented certificate chain could not be verified against "
                    "the system trust store.",
                    Severity.LOW,
                    untrusted,
                )
            )
        if expired:
            findings.append(
                _issue_finding(
                    target,
                    "active.tls.expired",
                    "TLS certificate has expired",
                    "At least one endpoint presented a certificate past its validity window.",
                    Severity.MEDIUM,
                    expired,
                )
            )
        if expiring:
            findings.append(
                _issue_finding(
                    target,
                    "active.tls.expiring",
                    "TLS certificate is nearing expiry",
                    f"At least one certificate expires within {config.expiry_warning_days} day(s).",
                    Severity.LOW,
                    expiring,
                )
            )
        if weak:
            findings.append(
                _issue_finding(
                    target,
                    "active.tls.weak_protocol",
                    "Weak TLS protocol version negotiated",
                    "At least one endpoint negotiated SSLv3, TLSv1.0, or TLSv1.1.",
                    Severity.MEDIUM,
                    weak,
                )
            )

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics=metrics,
            notes=tuple(notes),
        )


async def _fallback_candidates(
    ctx: ExecutionContext,
    target: str,
    config: TlsAnalysisConfig,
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
        module="active.tls",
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
        candidates.append(_Candidate(host, port, probe.address, "active.tls"))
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


def _known_tls_candidates(
    ctx: ExecutionContext,
    target: str,
    max_hosts: int,
) -> tuple[list[_Candidate], int]:
    ip_target = ip_literal(target) is not None
    selected: dict[tuple[str, int], _Candidate] = {}
    hosts: set[str] = set()
    known = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.SERVICE or not asset.in_scope:
            continue
        if asset.attributes.get("tls") is not True:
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
        known += 1
        if (host, port) in selected:
            continue
        if host not in hosts and len(hosts) >= max_hosts:
            continue
        hosts.add(host)
        source = asset.attributes.get("source")
        selected[(host, port)] = _Candidate(
            host,
            port,
            address,
            source if isinstance(source, str) else "active.services",
        )
    return list(selected.values()), known


def _analyzed(candidate: _Candidate, probe: TlsProbe, warning_days: int) -> _Analyzed:
    certificate = probe.certificate
    days = _days_remaining(certificate.not_after if certificate else None)
    expired = days is not None and days < 0
    expiring = days is not None and 0 <= days <= warning_days
    weak = probe.protocol in WEAK_PROTOCOLS
    return _Analyzed(
        candidate=candidate,
        probe=probe,
        days_remaining=days,
        expired=expired,
        expiring=expiring,
        weak_protocol=weak,
    )


def _days_remaining(not_after: str | None) -> int | None:
    if not not_after:
        return None
    try:
        deadline = datetime.fromisoformat(not_after)
    except ValueError:
        return None
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=UTC)
    return int((deadline - datetime.now(UTC)).total_seconds() // 86400)


def _service_asset(ctx: ExecutionContext, item: _Analyzed) -> Asset | None:
    candidate = item.candidate
    certificate = item.probe.certificate
    attributes: dict[str, object] = {
        "source": "active.tls",
        "host": candidate.host,
        "port": candidate.port,
        "protocol": "tcp",
        "address": candidate.address,
        "port_source": candidate.source,
        "tls": True,
        "tls_trusted": item.probe.trusted,
        "tls_protocol": item.probe.protocol,
        "tls_cipher": item.probe.cipher,
        "tls_bits": item.probe.bits,
        "tls_alpn": item.probe.alpn,
        "tls_weak_protocol": item.weak_protocol,
        "tls_expired": item.expired,
        "tls_expiring": item.expiring,
    }
    if item.days_remaining is not None:
        attributes["tls_days_remaining"] = item.days_remaining
    if item.probe.chain_sha256:
        attributes["tls_chain"] = list(item.probe.chain_sha256)
    if certificate is not None:
        if certificate.subject:
            attributes["tls_subject"] = certificate.subject
        if certificate.issuer:
            attributes["tls_issuer"] = certificate.issuer
        if certificate.not_before:
            attributes["tls_not_before"] = certificate.not_before
        if certificate.not_after:
            attributes["tls_not_after"] = certificate.not_after
        if certificate.sans:
            attributes["tls_sans"] = list(certificate.sans)
        if certificate.fingerprint_sha256:
            attributes["tls_fingerprint"] = certificate.fingerprint_sha256
    try:
        return Asset.create(
            AssetKind.SERVICE,
            f"{candidate.host}:{candidate.port}/tcp",
            in_scope=scope_allows_host(ctx, candidate.host),
            attributes=attributes,
        )
    except ValidationError:
        return None


def _certificate_assets(ctx: ExecutionContext, analyzed: list[_Analyzed]) -> tuple[Asset, ...]:
    grouped: dict[str, list[_Analyzed]] = {}
    for item in analyzed:
        certificate = item.probe.certificate
        if certificate is None or not certificate.fingerprint_sha256:
            continue
        grouped.setdefault(certificate.fingerprint_sha256, []).append(item)

    assets: list[Asset] = []
    for fingerprint, items in grouped.items():
        first = items[0]
        certificate = first.probe.certificate
        if certificate is None:  # pragma: no cover - guarded by grouping
            continue
        attributes: dict[str, object] = {
            "source": "active.tls",
            "hosts": [f"{item.candidate.host}:{item.candidate.port}/tcp" for item in items],
        }
        if certificate.subject:
            attributes["subject"] = certificate.subject
        if certificate.issuer:
            attributes["issuer"] = certificate.issuer
        if certificate.serial:
            attributes["serial"] = certificate.serial
        if certificate.not_before:
            attributes["not_before"] = certificate.not_before
        if certificate.not_after:
            attributes["not_after"] = certificate.not_after
        if certificate.sans:
            attributes["sans"] = list(certificate.sans)
        if first.probe.chain_sha256:
            attributes["chain"] = list(first.probe.chain_sha256)
        try:
            asset = Asset.create(
                AssetKind.CERTIFICATE,
                fingerprint,
                in_scope=all(scope_allows_host(ctx, item.candidate.host) for item in items),
                attributes=attributes,
            )
        except ValidationError:
            continue
        assets.append(asset)
    return tuple(assets)


def _summary_finding(target: str, analyzed: list[_Analyzed]) -> Finding:
    return Finding(
        module="active.tls",
        type="active.tls",
        title="TLS endpoints analysed",
        description=(
            f"{len(analyzed)} in-scope endpoint(s) completed a TLS handshake and were "
            "inspected for protocol, cipher, certificate, and expiry metadata."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "endpoints": len(analyzed),
            "trusted": sum(1 for item in analyzed if item.probe.trusted),
            "untrusted": sum(1 for item in analyzed if not item.probe.trusted),
            "expired": sum(1 for item in analyzed if item.expired),
            "expiring": sum(1 for item in analyzed if item.expiring),
            "weak_protocol": sum(1 for item in analyzed if item.weak_protocol),
            "sample": [
                {
                    "host": item.candidate.host,
                    "port": item.candidate.port,
                    "protocol": item.probe.protocol,
                    "cipher": item.probe.cipher,
                    "trusted": item.probe.trusted,
                    "subject": (item.probe.certificate.subject if item.probe.certificate else None),
                    "days_remaining": item.days_remaining,
                }
                for item in analyzed[:50]
            ],
        },
        tags=("active", "tls", "certificate"),
    )


def _issue_finding(
    target: str,
    finding_type: str,
    title: str,
    description: str,
    severity: Severity,
    items: list[_Analyzed],
) -> Finding:
    return Finding(
        module="active.tls",
        type=finding_type,
        title=title,
        description=description,
        severity=severity,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "endpoints": len(items),
            "sample": [
                {
                    "host": item.candidate.host,
                    "port": item.candidate.port,
                    "protocol": item.probe.protocol,
                    "days_remaining": item.days_remaining,
                    "certificate_error": item.probe.certificate_error,
                }
                for item in items[:50]
            ],
        },
        tags=("active", "tls", "certificate"),
    )


__all__ = ["FALLBACK_PORTS", "WEAK_PROTOCOLS", "ActiveTlsModule", "TlsAnalysisConfig"]
