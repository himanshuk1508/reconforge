"""Unit tests for the osint.historical module."""

from __future__ import annotations

import logging

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus
from reconforge.modules.osint.historical import (
    HistoricalIntelConfig,
    HistoricalIntelModule,
)
from tests.support import make_guard, make_scope


def _context(assets: tuple[Asset, ...] = ()) -> ExecutionContext:
    guard, _resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=CancellationToken(),
        logger=logging.getLogger("test.osint.historical"),
        target="example.com",
        known_assets=assets,
    )


async def test_historical_module_correlates_multiple_sources() -> None:
    # Asset from wayback
    wayback_asset = Asset.create(
        AssetKind.SUBDOMAIN,
        "old.example.com",
        attributes={"source": "passive.wayback"},
    )
    # Same asset from CT
    ct_asset = Asset.create(
        AssetKind.SUBDOMAIN,
        "old.example.com",
        attributes={"source": "passive.ct"},
    )
    # Unique asset from wayback
    unique_asset = Asset.create(
        AssetKind.SUBDOMAIN,
        "unique.example.com",
        attributes={"source": "passive.wayback"},
    )

    context = _context(assets=(wayback_asset, ct_asset, unique_asset))
    module = HistoricalIntelModule()
    result = await module.run(context, HistoricalIntelConfig())

    assert result.status is ModuleStatus.OK
    # Only old.example.com has 2 sources
    assert len(result.findings) == 1
    assert result.findings[0].asset_key == "old.example.com"
    assert result.findings[0].confidence == Confidence.MEDIUM
    assert result.metrics["correlated"] == 1


async def test_historical_module_no_correlations() -> None:
    wayback_asset = Asset.create(
        AssetKind.SUBDOMAIN,
        "old.example.com",
        attributes={"source": "passive.wayback"},
    )
    context = _context(assets=(wayback_asset,))
    module = HistoricalIntelModule()
    result = await module.run(context, HistoricalIntelConfig())

    assert result.status is ModuleStatus.OK
    assert len(result.findings) == 0
    assert result.metrics["correlated"] == 0
