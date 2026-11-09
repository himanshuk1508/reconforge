"""Helpers shared by passive modules.

Passive modules never contact the target. They query DNS or third-party data
providers, then classify every discovered name and address against the scope
before storage. Out-of-scope assets are marked, not queued.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ReconForgeError, ValidationError
from reconforge.models.assets import Asset, normalize_domain, normalize_host, normalize_url
from reconforge.models.enums import AssetKind, ModuleCategory, ModuleStatus
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.net.dns import DnsQuery
from reconforge.scope.models import ip_literal


def require_target(ctx: ExecutionContext) -> str:
    """Return the normalized scan target, which may be a domain or an IP."""

    if ctx.target is None:
        raise ValidationError("module requires a scan target")
    return ctx.target


def require_domain(ctx: ExecutionContext) -> str:
    """Return the normalized scan target, rejecting IP-only targets."""

    return normalize_domain(require_target(ctx))


@dataclass(frozen=True, slots=True)
class AddressResolution:
    """Addresses resolved for a scan target plus any per-record-type failures."""

    addresses: tuple[str, ...] = ()
    errors: tuple[ModuleError, ...] = ()
    truncated: bool = False


async def resolve_target_addresses(
    ctx: ExecutionContext,
    dns: DnsQuery,
    *,
    module: str,
    limit: int,
    record_types: tuple[str, ...] = ("A", "AAAA"),
) -> AddressResolution:
    """Resolve the scan target to unique address literals.

    An IP target is returned without a DNS query. A and AAAA failures are
    reported rather than raised so callers can distinguish "no answers" from
    "the resolver is down".
    """

    if limit < 1:
        raise ValueError("limit must be positive")
    literal = ip_literal(require_target(ctx))
    if literal is not None:
        return AddressResolution(addresses=(str(literal),))

    target = require_target(ctx)
    outcomes = await asyncio.gather(
        *(dns.query(target, rdtype) for rdtype in record_types),
        return_exceptions=True,
    )
    addresses: list[str] = []
    errors: list[ModuleError] = []
    for outcome in outcomes:
        if isinstance(outcome, asyncio.CancelledError):
            raise outcome
        if isinstance(outcome, BaseException):
            errors.append(module_error(module, outcome))
            continue
        for record in outcome:
            address = ip_literal(record.value)
            if address is not None:
                addresses.append(str(address))

    unique = tuple(dict.fromkeys(addresses))
    return AddressResolution(
        addresses=unique[:limit],
        errors=tuple(errors),
        truncated=len(unique) > limit,
    )


def is_global_address(value: str) -> bool:
    """True when ``value`` is a globally routable unicast address."""

    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def require_dns(ctx: ExecutionContext) -> DnsQuery:
    if ctx.dns is None:
        raise NetworkError("DNS record client is not configured for this scan")
    return ctx.dns


def scope_allows_host(ctx: ExecutionContext, host: str) -> bool:
    return ctx.scope.matcher.check_host(host).allowed


def host_asset(
    ctx: ExecutionContext,
    target: str,
    host: str,
    *,
    attributes: Mapping[str, object] | None = None,
) -> Asset | None:
    """Create a domain/subdomain/host asset, or ``None`` for invalid names."""

    try:
        normalized = normalize_host(host)
    except ValidationError:
        return None
    if normalized == target:
        kind = AssetKind.DOMAIN
    elif normalized.endswith(f".{target}"):
        kind = AssetKind.SUBDOMAIN
    else:
        kind = AssetKind.HOST
    return Asset.create(
        kind,
        normalized,
        in_scope=scope_allows_host(ctx, normalized),
        attributes=attributes,
    )


def ip_asset(
    ctx: ExecutionContext,
    value: str,
    *,
    attributes: Mapping[str, object] | None = None,
) -> Asset | None:
    try:
        decision = ctx.scope.matcher.check_host(value)
        return Asset.create(
            AssetKind.IP,
            value,
            in_scope=decision.allowed,
            attributes=attributes,
        )
    except ValidationError:
        return None


def url_asset(
    ctx: ExecutionContext,
    value: str,
    *,
    attributes: Mapping[str, object] | None = None,
) -> Asset | None:
    try:
        normalized = normalize_url(value)
        parsed = urlsplit(normalized)
        if not parsed.hostname:
            return None
        in_scope = scope_allows_host(ctx, parsed.hostname)
        return Asset.create(
            AssetKind.URL,
            normalized,
            in_scope=in_scope,
            attributes=attributes,
        )
    except ValidationError:
        return None


def module_error(module: str, exc: BaseException) -> ModuleError:
    code = exc.code if isinstance(exc, ReconForgeError) else "module.error"
    return ModuleError(
        code=code,
        message=str(exc) or type(exc).__name__,
        retryable=isinstance(exc, NetworkError),
        context={"module": module},
    )


def build_result(
    *,
    module: str,
    category: ModuleCategory,
    target: str,
    started_at: datetime,
    finished_at: datetime,
    assets: list[Asset],
    findings: list[Finding],
    errors: list[ModuleError],
    metrics: Mapping[str, float],
    notes: tuple[str, ...] = (),
) -> ModuleResult:
    status = ModuleStatus.PARTIAL if errors else ModuleStatus.OK
    return ModuleResult(
        module=module,
        category=category,
        target=target,
        status=status,
        started_at=started_at,
        finished_at=finished_at,
        assets=tuple(assets),
        findings=tuple(findings),
        errors=tuple(errors),
        metrics=metrics,
        notes=notes,
    )


__all__ = [
    "AddressResolution",
    "build_result",
    "host_asset",
    "ip_asset",
    "is_global_address",
    "module_error",
    "require_dns",
    "require_domain",
    "require_target",
    "resolve_target_addresses",
    "scope_allows_host",
    "url_asset",
]
