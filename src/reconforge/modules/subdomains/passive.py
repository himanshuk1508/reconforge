"""Passive subdomain aggregation from free public sources.

Certificate Transparency and the Wayback Machine are queried for names that
belong to the target. The target itself is never contacted: names are collected
from public indexes, normalised, validated through the operator's resolver, and
stored with an explicit in-scope flag.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ProviderError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    host_asset,
    ip_asset,
    module_error,
    require_dns,
    require_domain,
)
from reconforge.modules.subdomains._shared import (
    NameResolution,
    resolve_names,
    sanitize_candidate,
)
from reconforge.providers.crtsh import CrtshProvider
from reconforge.providers.wayback import WaybackProvider

_ALLOWED_SOURCES = frozenset({"crtsh", "wayback"})
_MAX_IP_ASSETS = 500


@dataclass(frozen=True, slots=True)
class PassiveSubdomainsConfig:
    """Source selection and output bounds."""

    sources: tuple[str, ...] = ("crtsh", "wayback")
    max_names: int = 1000
    validate: bool = True
    resolve_concurrency: int = 10
    max_addresses_per_name: int = 10

    def __post_init__(self) -> None:
        raw: object = self.sources
        if isinstance(raw, str):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("sources must be a list")
        normalized: list[str] = []
        for item in raw:
            source = str(item).strip().casefold()
            if source not in _ALLOWED_SOURCES:
                raise ValueError(
                    f"unknown subdomain source: {item!r} "
                    f"(choose from {', '.join(sorted(_ALLOWED_SOURCES))})"
                )
            if source not in normalized:
                normalized.append(source)
        if not normalized:
            raise ValueError("at least one subdomain source is required")
        object.__setattr__(self, "sources", tuple(normalized))
        if not 1 <= self.max_names <= 20_000:
            raise ValueError("max_names must be between 1 and 20000")
        if not isinstance(self.validate, bool):
            raise ValueError("validate must be a boolean")
        if not 1 <= self.resolve_concurrency <= 100:
            raise ValueError("resolve_concurrency must be between 1 and 100")
        if not 1 <= self.max_addresses_per_name <= 100:
            raise ValueError("max_addresses_per_name must be between 1 and 100")


class PassiveSubdomainsModule(BaseModule[PassiveSubdomainsConfig]):
    name = "Passive subdomain aggregation"
    slug = "subdomain.passive"
    description = "Collect target subdomains from public CT and archive indexes."
    category = ModuleCategory.SUBDOMAIN
    config_type = PassiveSubdomainsConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: PassiveSubdomainsConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        if ctx.providers is None:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no provider runtime is configured",
            )

        enabled = [source for source in config.sources if ctx.providers.enabled(source)]
        if not enabled:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="every configured subdomain source is disabled",
            )

        ctx.check_cancelled()
        errors: list[ModuleError] = []
        notes: list[str] = []
        discovered: dict[str, set[str]] = {}
        succeeded = 0

        if "crtsh" in enabled:
            try:
                entries = await CrtshProvider(ctx.providers).search(
                    target,
                    max_entries=min(config.max_names * 2, 5000),
                )
            except ProviderError as exc:
                errors.append(module_error(self.slug, exc))
            else:
                succeeded += 1
                for entry in entries:
                    for raw in (entry.common_name, *entry.names):
                        name = sanitize_candidate(target, raw)
                        if name is not None:
                            discovered.setdefault(name, set()).add("crtsh")

        if "wayback" in enabled:
            try:
                rows = await WaybackProvider(ctx.providers).search(
                    target,
                    max_pages=3,
                    max_urls=min(config.max_names * 2, 5000),
                )
            except ProviderError as exc:
                errors.append(module_error(self.slug, exc))
            else:
                succeeded += 1
                for row in rows:
                    hostname = urlsplit(row.url).hostname
                    if hostname is None:
                        continue
                    name = sanitize_candidate(target, hostname)
                    if name is not None:
                        discovered.setdefault(name, set()).add("wayback")

        if succeeded == 0:
            if errors:
                raise NetworkError(
                    f"all passive subdomain sources failed for {target}",
                    detail="; ".join(error.message for error in errors[:3]),
                )
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=errors,
                metrics={"sources": 0, "candidates": 0, "subdomains": 0},
                notes=("no source returned usable data",),
            )

        candidates = list(discovered)[: config.max_names]
        if len(discovered) > config.max_names:
            notes.append("candidate subdomains were truncated to the configured cap")
        if len(enabled) > succeeded:
            notes.append("one or more configured sources failed")

        dns = require_dns(ctx)
        resolutions: dict[str, NameResolution] = {}
        if config.validate and candidates:
            ctx.check_cancelled()
            resolved = await resolve_names(
                dns,
                candidates,
                module=self.slug,
                concurrency=config.resolve_concurrency,
                max_addresses=config.max_addresses_per_name,
                limiter=ctx.limiter,
            )
            resolutions = {resolution.name: resolution for resolution in resolved}
            errors.extend(error for resolution in resolved for error in resolution.errors)
            if not any(resolution.resolved for resolution in resolved):
                notes.append("no discovered name resolved through the configured resolver")

        assets: dict[str, Asset] = {}
        ip_total = 0
        for name in candidates:
            resolution = resolutions.get(name)
            sources = sorted(discovered[name])
            attributes: dict[str, object] = {
                "source": self.slug,
                "sources": sources,
                "resolved": resolution.resolved if resolution is not None else None,
                "addresses": list(resolution.addresses) if resolution is not None else [],
                "cnames": list(resolution.cnames) if resolution is not None else [],
            }
            asset = host_asset(ctx, target, name, attributes=attributes)
            if asset is not None:
                assets[asset.dedupe_key] = asset

            if resolution is not None:
                for address in resolution.addresses:
                    if ip_total >= _MAX_IP_ASSETS:
                        break
                    address_asset = ip_asset(
                        ctx,
                        address,
                        attributes={"source": self.slug, "name": name},
                    )
                    if address_asset is not None:
                        assets[address_asset.dedupe_key] = address_asset
                        ip_total += 1
                for cname in resolution.cnames:
                    cname_asset = host_asset(
                        ctx,
                        target,
                        cname,
                        attributes={"source": self.slug, "cname_for": name},
                    )
                    if cname_asset is not None:
                        assets[cname_asset.dedupe_key] = cname_asset

        source_summary = {
            source: sum(1 for values in discovered.values() if source in values)
            for source in enabled
        }
        findings = [
            Finding(
                module=self.slug,
                type="subdomain.passive",
                title="Subdomains discovered in public indexes",
                description=(
                    f"{len(candidates)} target subdomain(s) were discovered across "
                    f"{succeeded} public source(s)."
                ),
                severity=Severity.INFO,
                confidence=Confidence.HIGH if "crtsh" in enabled else Confidence.MEDIUM,
                asset_key=target,
                evidence={
                    "sources": source_summary,
                    "sample": candidates[:50],
                    "validated": bool(config.validate),
                },
                tags=("subdomain", "passive", "ct", "wayback"),
            )
        ]
        if not candidates:
            notes.append("no target subdomains were present in the public sources")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings if candidates else [],
            errors=errors,
            metrics={
                "sources": succeeded,
                "candidates": len(candidates),
                "subdomains": len(candidates),
                "resolved": sum(1 for resolution in resolutions.values() if resolution.resolved),
            },
            notes=tuple(notes),
        )


__all__ = ["PassiveSubdomainsConfig", "PassiveSubdomainsModule"]
