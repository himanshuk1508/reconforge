"""Helpers shared by active reconnaissance modules.

Active modules operate on the scan target plus in-scope host assets discovered
earlier, validate every address and port through the scope guard, and share the
scan's rate limiter. Keeping those steps in one place means the port scanner and
the service detector cannot drift apart on scope or cancellation behaviour.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping, Sequence

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation
from reconforge.models.enums import AssetKind
from reconforge.models.results import ModuleError
from reconforge.modules.passive._shared import module_error
from reconforge.net.ports import TcpProbe
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.scope.models import ip_literal

DEFAULT_PORTS = (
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
HOST_KINDS = frozenset({AssetKind.DOMAIN, AssetKind.SUBDOMAIN, AssetKind.HOST, AssetKind.IP})
CURATED_HEADERS = frozenset(
    {
        "cache-control",
        "content-language",
        "content-security-policy",
        "content-security-policy-report-only",
        "content-type",
        "cross-origin-embedder-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "permissions-policy",
        "referrer-policy",
        "server",
        "strict-transport-security",
        "via",
        "x-aspnet-version",
        "x-content-type-options",
        "x-frame-options",
        "x-generator",
        "x-powered-by",
        "x-xss-protection",
    }
)
_MAX_HEADER_VALUE_CHARS = 256


def curated_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a bounded, sensitive-data-free subset of response headers."""

    selected: dict[str, str] = {}
    for name in sorted(CURATED_HEADERS):
        value = headers.get(name)
        if not value:
            continue
        collapsed = " ".join(value.split())
        if collapsed:
            selected[name] = collapsed[:_MAX_HEADER_VALUE_CHARS]
    return selected


def normalize_ports(value: object) -> tuple[int, ...]:
    """Validate, deduplicate, and freeze a configured port list."""

    raw = value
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
    return tuple(normalized)


def candidate_hosts(ctx: ExecutionContext, target: str, limit: int) -> tuple[str, ...]:
    """Return the target plus earlier in-scope host assets inside its tree."""

    ip_target = ip_literal(target) is not None
    hosts = [target]
    seen = {target}
    for asset in sorted(ctx.known_assets, key=lambda item: (item.kind.value, item.normalized)):
        if len(hosts) >= limit:
            break
        if not asset.in_scope or asset.kind not in HOST_KINDS:
            continue
        value = asset.normalized
        if value != target and (ip_target or not value.endswith(f".{target}")):
            continue
        if value in seen:
            continue
        seen.add(value)
        hosts.append(value)
    return tuple(hosts)


def allowed_ports(ctx: ExecutionContext, ports: Iterable[int]) -> tuple[tuple[int, ...], int]:
    """Filter configured ports through the scope allowlist."""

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


def authority(host: str) -> str:
    """Render a host for a URL authority, bracketing IPv6 literals."""

    return f"[{host}]" if ":" in host else host


async def resolve_hosts(
    ctx: ExecutionContext,
    hosts: Sequence[str],
    *,
    module: str,
    max_addresses: int,
    concurrency: int,
) -> tuple[dict[str, tuple[str, ...]], list[ModuleError]]:
    """Resolve and validate every candidate host, keeping partial success."""

    semaphore = asyncio.Semaphore(concurrency)
    errors: list[ModuleError] = []

    async def resolve(host: str) -> tuple[str, tuple[str, ...]]:
        async with semaphore:
            ctx.check_cancelled()
            try:
                addresses = await ctx.scope.require_host(host)
            except ReconForgeError as exc:
                errors.append(module_error(module, exc))
                return host, ()
            return host, tuple(str(address) for address in addresses[:max_addresses])

    resolved = await asyncio.gather(*(resolve(host) for host in hosts))
    return {host: addresses for host, addresses in resolved if addresses}, errors


async def probe_ports(
    ctx: ExecutionContext,
    resolved: dict[str, tuple[str, ...]],
    ports: Sequence[int],
    *,
    concurrency: int,
    timeout_s: float,
) -> tuple[tuple[str, int, TcpProbe], ...]:
    """Connect to every resolved address/port pair under the shared limiter."""

    limiter = ctx.limiter or HostRateLimiter(
        ctx.config.rate_limit.global_rps,
        ctx.config.rate_limit.per_host_rps,
        burst=ctx.config.rate_limit.burst,
    )
    semaphore = asyncio.Semaphore(concurrency)

    async def probe(host: str, address: str, port: int) -> tuple[str, int, TcpProbe]:
        async with semaphore:
            ctx.check_cancelled()
            await limiter.acquire(host)
            return host, port, await ctx.tcp.connect(address, port, timeout_s=timeout_s)

    return tuple(
        await asyncio.gather(
            *(
                probe(host, address, port)
                for host, addresses in resolved.items()
                for address in addresses
                for port in ports
            )
        )
    )


__all__ = [
    "CURATED_HEADERS",
    "DEFAULT_PORTS",
    "HOST_KINDS",
    "allowed_ports",
    "authority",
    "candidate_hosts",
    "curated_headers",
    "normalize_ports",
    "probe_ports",
    "resolve_hosts",
]
