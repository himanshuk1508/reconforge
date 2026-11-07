"""Helpers shared by passive modules.

Passive modules never contact the target. They query DNS or third-party data
providers, then classify every discovered name and address against the scope
before storage. Out-of-scope assets are marked, not queued.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ReconForgeError, ValidationError
from reconforge.models.assets import Asset, normalize_domain, normalize_host, normalize_url
from reconforge.models.enums import AssetKind, ModuleCategory, ModuleStatus
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.net.dns import DnsQuery


def require_domain(ctx: ExecutionContext) -> str:
    """Return the normalized scan target, rejecting IP-only targets."""

    if ctx.target is None:
        raise ValidationError("module requires a scan target")
    return normalize_domain(ctx.target)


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
    "build_result",
    "host_asset",
    "ip_asset",
    "module_error",
    "require_dns",
    "require_domain",
    "scope_allows_host",
    "url_asset",
]
