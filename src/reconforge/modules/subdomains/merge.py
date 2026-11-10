"""Deterministic cross-module merge and confidence scoring.

Discovery modules report the same host independently and with different levels of
evidence. This module consumes the engine's earlier-phase asset set, merges
duplicate host assets, attaches the contributing module sources, and assigns a
bounded confidence value. It performs no network work and never changes scope.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import build_result, require_target

_HOST_KINDS = frozenset({AssetKind.DOMAIN, AssetKind.SUBDOMAIN, AssetKind.HOST})


@dataclass(frozen=True, slots=True)
class SubdomainMergeConfig:
    """Bounds for the merged inventory and its evidence sample."""

    max_hosts: int = 5000
    sample_size: int = 50

    def __post_init__(self) -> None:
        if not 1 <= self.max_hosts <= 50_000:
            raise ValueError("max_hosts must be between 1 and 50000")
        if not 1 <= self.sample_size <= 500:
            raise ValueError("sample_size must be between 1 and 500")


@dataclass(frozen=True, slots=True)
class MergedHost:
    """One deduplicated host plus its deterministic confidence and sources."""

    asset: Asset
    confidence: Confidence
    module_sources: tuple[str, ...]


def score_confidence(module_sources: Sequence[str], *, resolved: bool) -> Confidence:
    """Score a host from independent module overlap and DNS evidence.

    The rule is intentionally simple and deterministic: two or more independent
    modules agree -> high; one module with DNS answers -> medium; otherwise low.
    """

    if len(set(module_sources)) >= 2:
        return Confidence.HIGH
    if resolved:
        return Confidence.MEDIUM
    return Confidence.LOW


def merge_host_assets(
    assets: Iterable[Asset],
    *,
    target: str,
    limit: int,
) -> tuple[MergedHost, ...]:
    """Merge in-scope host assets at or below ``target``, preserving order."""

    if limit < 1:
        raise ValueError("limit must be positive")
    merged: dict[str, MergedHost] = {}
    for asset in assets:
        if not asset.in_scope or asset.kind not in _HOST_KINDS:
            continue
        value = asset.normalized
        if value != target and not value.endswith(f".{target}"):
            continue
        if value in merged:
            continue
        sources = _asset_sources(asset)
        confidence = score_confidence(sources, resolved=_resolved(asset))
        attributes = dict(asset.attributes)
        attributes["module_sources"] = list(sources)
        attributes["confidence"] = confidence.value
        attributes["merged"] = True
        merged[value] = MergedHost(
            asset=dataclasses.replace(asset, attributes=attributes),
            confidence=confidence,
            module_sources=sources,
        )
        if len(merged) >= limit:
            break
    return tuple(merged.values())


class SubdomainMergeModule(BaseModule[SubdomainMergeConfig]):
    name = "Subdomain merge and confidence"
    slug = "subdomain.merge"
    description = "Merge host assets from earlier modules and score their confidence."
    category = ModuleCategory.ACTIVE
    config_type = SubdomainMergeConfig
    requires_network = False
    requires_authorization = False

    async def run(self, ctx: ExecutionContext, config: SubdomainMergeConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        merged = merge_host_assets(ctx.known_assets, target=target, limit=config.max_hosts)
        if not merged:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no in-scope host assets were available to merge",
            )

        counts = dict.fromkeys(Confidence, 0)
        for host in merged:
            counts[host.confidence] += 1
        sources = sorted({source for host in merged for source in host.module_sources})
        overall = (
            Confidence.HIGH
            if counts[Confidence.HIGH]
            else Confidence.MEDIUM
            if counts[Confidence.MEDIUM]
            else Confidence.LOW
        )

        finding = Finding(
            module=self.slug,
            type="subdomain.merge",
            title="Merged subdomain inventory",
            description=(
                f"Merged {len(merged)} in-scope host(s) from {len(sources)} module source(s)."
            ),
            severity=Severity.INFO,
            confidence=overall,
            asset_key=target,
            evidence={
                "hosts": len(merged),
                "high": counts[Confidence.HIGH],
                "medium": counts[Confidence.MEDIUM],
                "low": counts[Confidence.LOW],
                "sources": sources,
                "sample": [
                    {
                        "name": host.asset.value,
                        "confidence": host.confidence.value,
                        "sources": list(host.module_sources),
                    }
                    for host in merged[: config.sample_size]
                ],
            },
            tags=("subdomain", "merge", "confidence"),
        )

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=[host.asset for host in merged],
            findings=[finding],
            errors=[],
            metrics={
                "hosts": len(merged),
                "high": counts[Confidence.HIGH],
                "medium": counts[Confidence.MEDIUM],
                "low": counts[Confidence.LOW],
                "sources": len(sources),
            },
            notes=(f"merged {len(merged)} host asset(s) from {len(sources)} module source(s)",),
        )


def _asset_sources(asset: Asset) -> tuple[str, ...]:
    sources: set[str] = set()
    raw = asset.attributes.get("module_sources")
    if isinstance(raw, list | tuple | set | frozenset):
        sources.update(item for item in raw if isinstance(item, str) and item)
    single = asset.attributes.get("source")
    if isinstance(single, str) and single:
        sources.add(single)
    return tuple(sorted(sources))


def _resolved(asset: Asset) -> bool:
    for key in ("addresses", "cnames"):
        value = asset.attributes.get(key)
        if isinstance(value, list | tuple) and value:
            return True
    return asset.attributes.get("resolved") is True


__all__ = [
    "MergedHost",
    "SubdomainMergeConfig",
    "SubdomainMergeModule",
    "merge_host_assets",
    "score_confidence",
]
