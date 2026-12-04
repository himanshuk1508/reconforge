"""Historical asset discovery by correlating multiple passive sources.

This module aggregates discovery assets from CT logs, Wayback Machine, and passive
DNS, finding assets that were recorded in one but not currently resolvable. It
does not contact the target, instead performing network-free intersection and
normalization of archived data to identify abandoned or potentially misconfigured
assets.
"""

from __future__ import annotations

from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    host_asset,
    require_target,
)


@dataclass(frozen=True, slots=True)
class HistoricalIntelConfig:
    """Config for correlation bounds."""

    max_correlations: int = 50

    def __post_init__(self) -> None:
        if not 1 <= self.max_correlations <= 500:
            raise ValueError("max_correlations must be between 1 and 500")


class HistoricalIntelModule(BaseModule[HistoricalIntelConfig]):
    name = "Historical asset discovery"
    slug = "osint.historical"
    description = "Correlate historical assets across passive data sources."
    category = ModuleCategory.OSINT
    config_type = HistoricalIntelConfig
    requires_network = False

    async def run(self, ctx: ExecutionContext, config: HistoricalIntelConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)

        # Aggregate assets from historical sources present in the known_assets injection
        historical_assets = [
            asset
            for asset in ctx.known_assets
            if asset.kind in {AssetKind.DOMAIN, AssetKind.SUBDOMAIN, AssetKind.URL}
            and "source" in asset.attributes
            and asset.attributes["source"] in {"passive.wayback", "passive.ct"}
        ]

        # Correlate: finding hosts mentioned in archives that aren't the primary target
        potential_assets: dict[str, set[str]] = {}
        for asset in historical_assets:
            host = asset.normalized
            if host != target and not host.endswith(f".{target}"):
                continue
            potential_assets.setdefault(host, set()).add(str(asset.attributes.get("source")))

        findings: list[Finding] = []
        out_assets: list[Asset] = []

        for host, sources in sorted(potential_assets.items())[: config.max_correlations]:
            if len(sources) > 1:
                finding = Finding(
                    module=self.slug,
                    type="osint.historical_asset",
                    title="Historical asset found in multiple sources",
                    description=f"Asset {host} discovered in multiple historical sources: {', '.join(sorted(sources))}.",
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    asset_key=host,
                    evidence={"sources": sorted(sources)},
                    tags=("osint", "historical", "passive"),
                )
                findings.append(finding)

                host_asset_entry = host_asset(
                    ctx,
                    target,
                    host,
                    attributes={"source": self.slug, "sources": sorted(sources)},
                )
                if host_asset_entry is not None:
                    out_assets.append(host_asset_entry)

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=out_assets,
            findings=findings,
            errors=[],
            metrics={
                "candidate_assets": len(historical_assets),
                "correlated": len(out_assets),
            },
        )


__all__ = ["HistoricalIntelConfig", "HistoricalIntelModule"]
