"""Scoped HTTP method checks for authorized targets.

The module consumes the `url` assets emitted by `active.http` and sends only
methods that the scope file explicitly allows. By default it sends `OPTIONS`,
which is safe and idempotent, and records the `Allow` header each response
advertises. It never sends state-changing methods, follows no redirects by
default, and reports advertised-but-untested methods rather than probing them.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, DenialReason, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import authority, candidate_hosts
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.scope.models import ip_literal

# Only safe, idempotent methods may be configured. State-changing methods are
# reported from `Allow` headers but never sent.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_RISKY_METHODS = frozenset({"PUT", "DELETE", "PATCH", "CONNECT", "TRACE"})
_METHOD_TOKEN_RE = re.compile(r"[A-Z][A-Z-]{0,31}")
_MAX_ALLOW_CHARS = 256


@dataclass(frozen=True, slots=True)
class MethodCheckConfig:
    """Bounds for URL selection, method probes, and concurrency."""

    methods: tuple[str, ...] = ("OPTIONS",)
    max_urls: int = 50
    concurrency: int = 5
    max_redirects: int = 0

    def __post_init__(self) -> None:
        methods = _normalize_methods(self.methods)
        object.__setattr__(self, "methods", methods)
        if not 1 <= self.max_urls <= 1000:
            raise ValueError("max_urls must be between 1 and 1000")
        if not 1 <= self.concurrency <= 50:
            raise ValueError("concurrency must be between 1 and 50")
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be between 0 and 10")


@dataclass(slots=True)
class _UrlResult:
    url: str
    statuses: dict[str, int] = field(default_factory=dict)
    advertised: set[str] = field(default_factory=set)
    redirected: set[str] = field(default_factory=set)
    failed: set[str] = field(default_factory=set)


class ActiveMethodsModule(BaseModule[MethodCheckConfig]):
    name = "HTTP method checks"
    slug = "active.methods"
    description = "Probe scope-allowed HTTP methods and report advertised methods."
    category = ModuleCategory.ACTIVE
    config_type = MethodCheckConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.http",)

    async def run(self, ctx: ExecutionContext, config: MethodCheckConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)

        methods = tuple(
            method for method in config.methods if method in ctx.scope.spec.allow_methods
        )
        if not methods:
            allowed = ", ".join(sorted(ctx.scope.spec.allow_methods)) or "(none)"
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "none of the configured methods are allowed by the scope file; "
                    f"allowed methods: {allowed}"
                ),
            )

        urls, url_assets = _collected(ctx, target, config.max_urls)
        if not urls:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none are in-scope web URLs to probe",
                )
            urls = _fallback_targets(ctx, target, config)
            if not urls:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web target was available to probe",
                )
            notes = ["no URL assets were available; probing hosts directly"]
        else:
            notes = ["probing the URLs collected by active.http"]

        if len(methods) < len(config.methods):
            notes.append("one or more configured methods were filtered by scope")

        results = {url: _UrlResult(url) for url in urls}
        errors: list[ModuleError] = []
        semaphore = asyncio.Semaphore(config.concurrency)

        async def probe(url: str, method: str) -> None:
            result = results[url]
            async with semaphore:
                ctx.check_cancelled()
                try:
                    response = await ctx.http.request(
                        method,
                        url,
                        max_redirects=config.max_redirects,
                    )
                except ScopeViolation as exc:
                    if exc.reason == DenialReason.REDIRECT_LIMIT.value:
                        result.redirected.add(method)
                        return
                    errors.append(module_error(self.slug, exc))
                    return
                except ReconForgeError:
                    result.failed.add(method)
                    return
            result.statuses[method] = response.status_code
            result.advertised.update(_advertised(response.header("allow")))

        await asyncio.gather(*(probe(url, method) for url in urls for method in methods))

        assets: dict[str, Asset] = {}
        for url in urls:
            asset = _url_asset(url, results[url])
            if asset is not None:
                assets[asset.dedupe_key] = asset

        risky = {
            url: sorted(result.advertised & _RISKY_METHODS)
            for url, result in results.items()
            if result.advertised & _RISKY_METHODS
        }
        advertised = {
            url: sorted(result.advertised) for url, result in results.items() if result.advertised
        }
        redirected = sum(len(result.redirected) for result in results.values())
        failed = sum(len(result.failed) for result in results.values())

        if errors:
            notes.append("one or more method probes were blocked by scope")
        if failed:
            notes.append(f"{failed} method probe(s) failed before a response")
        if redirected:
            notes.append("a response redirected; the redirect was not followed")
        if methods and not advertised:
            notes.append("no response advertised an Allow header")

        findings: list[Finding] = [_summary_finding(target, results, len(urls) * len(methods))]
        if risky:
            findings.append(_risky_finding(risky))

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics={
                "urls": len(urls),
                "methods": len(methods),
                "probes": len(urls) * len(methods),
                "advertised": len(advertised),
                "risky": len(risky),
                "redirected": redirected,
                "failed": failed,
                "errors": len(errors),
            },
            notes=tuple(notes),
        )


def _normalize_methods(value: object) -> tuple[str, ...]:
    if isinstance(value, str) or not isinstance(value, tuple | list):
        raise ValueError("methods must be a list of HTTP methods")
    normalized: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("methods must contain strings")
        method = item.strip().upper()
        if method not in _SAFE_METHODS:
            allowed = ", ".join(sorted(_SAFE_METHODS))
            raise ValueError(f"unsupported method for checks: {item!r}; allowed: {allowed}")
        if method not in normalized:
            normalized.append(method)
    if not normalized:
        raise ValueError("methods must contain at least one method")
    return tuple(normalized)


def _collected(ctx: ExecutionContext, target: str, max_urls: int) -> tuple[list[str], int]:
    ip_target = ip_literal(target) is not None
    selected: list[str] = []
    seen: set[str] = set()
    url_assets = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.URL or not asset.in_scope:
            continue
        host = _host(asset.normalized)
        if not host:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        url_assets += 1
        if asset.normalized in seen or len(selected) >= max_urls:
            continue
        seen.add(asset.normalized)
        selected.append(asset.normalized)
    return selected, url_assets


def _fallback_targets(
    ctx: ExecutionContext,
    target: str,
    config: MethodCheckConfig,
) -> list[str]:
    schemes = [scheme for scheme in ("https", "http") if scheme in ctx.scope.spec.allow_schemes]
    return [
        f"{scheme}://{authority(host)}/"
        for host in candidate_hosts(ctx, target, config.max_urls)
        for scheme in schemes
    ][: config.max_urls]


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").casefold()


def _advertised(value: str | None) -> set[str]:
    if not value:
        return set()
    selected: set[str] = set()
    for token in value[:_MAX_ALLOW_CHARS].split(","):
        method = token.strip().upper()
        if _METHOD_TOKEN_RE.fullmatch(method):
            selected.add(method)
    return selected


def _url_asset(url: str, result: _UrlResult) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.URL,
            url,
            attributes={
                "source": "active.methods",
                "method_status": dict(sorted(result.statuses.items())),
                "advertised_methods": sorted(result.advertised),
                "method_redirects": sorted(result.redirected),
                "method_failures": sorted(result.failed),
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    results: dict[str, _UrlResult],
    probes: int,
) -> Finding:
    evidence = {
        "probes": probes,
        "urls": [
            {
                "url": result.url,
                "statuses": dict(sorted(result.statuses.items())),
                "advertised": sorted(result.advertised),
                "redirected": sorted(result.redirected),
                "failed": sorted(result.failed),
            }
            for result in results.values()
        ],
    }
    observed = any(result.advertised for result in results.values())
    return Finding(
        module="active.methods",
        type="active.methods",
        title="HTTP methods probed",
        description=(
            f"{probes} scope-allowed method probe(s) were sent to {len(results)} in-scope URL(s)."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH if observed else Confidence.MEDIUM,
        asset_key=target,
        evidence=evidence,
        tags=("active", "http", "methods"),
    )


def _risky_finding(risky: dict[str, list[str]]) -> Finding:
    return Finding(
        module="active.methods",
        type="active.methods.risky",
        title="State-changing HTTP methods advertised",
        description=(
            "One or more responses advertise methods that are not probed by this "
            "module. Review the application's authorization controls for them."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence={"urls": risky},
        tags=("active", "http", "methods", "posture"),
    )


__all__ = ["ActiveMethodsModule", "MethodCheckConfig"]
