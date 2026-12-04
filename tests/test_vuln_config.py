"""Unit tests for the vuln.config configuration analysis module."""

from __future__ import annotations

import logging

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus, Severity
from reconforge.modules.vuln.config import ConfigAnalysisConfig, ConfigAnalysisModule
from tests.support import make_guard, make_scope


def _context(assets: tuple[Asset, ...] = ()) -> ExecutionContext:
    guard, _resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=CancellationToken(),
        logger=logging.getLogger("test.vuln.config"),
        target="example.com",
        known_assets=assets,
    )


def _url(value: str, **attributes: object) -> Asset:
    return Asset.create(AssetKind.URL, value, attributes=attributes)


def _service(value: str, **attributes: object) -> Asset:
    return Asset.create(AssetKind.SERVICE, value, attributes=attributes)


async def test_config_analysis_reports_header_gaps() -> None:
    asset = _url(
        "https://www.example.com/",
        source="active.http",
        missing_security_headers=["content-security-policy", "x-frame-options"],
        weak_security_headers=["strict-transport-security"],
    )
    result = await ConfigAnalysisModule().run(_context((asset,)), ConfigAnalysisConfig())

    assert result.status is ModuleStatus.OK
    types = {finding.type for finding in result.findings}
    assert "vuln.config.headers" in types
    assert "vuln.config.header_missing" in types
    assert "vuln.config.header_weak" in types
    assert result.metrics["header_gaps"] == 3


async def test_config_analysis_reports_tls_gaps() -> None:
    asset = _service(
        "www.example.com:443/tcp",
        tls=True,
        tls_trusted=False,
        tls_weak_protocol=True,
        tls_expired=True,
        tls_expiring=False,
        tls_protocol="TLSv1",
        tls_days_remaining=-3,
    )
    result = await ConfigAnalysisModule().run(_context((asset,)), ConfigAnalysisConfig())

    assert result.status is ModuleStatus.OK
    types = {finding.type for finding in result.findings}
    assert "vuln.config.tls" in types
    assert "vuln.config.tls_weak_protocol" in types
    assert "vuln.config.tls_expired" in types
    assert "vuln.config.tls_untrusted" in types
    assert result.metrics["tls_gaps"] == 3


async def test_config_analysis_reports_exposed_files() -> None:
    assets = (
        _url("https://www.example.com/.env", source="fuzz.discovery"),
        _url("https://www.example.com/.git/config", source="fuzz.discovery"),
        _url("https://www.example.com/index.html", source="fuzz.discovery"),
        _url("https://www.example.com/.env", source="active.http"),
    )
    result = await ConfigAnalysisModule().run(_context(assets), ConfigAnalysisConfig())

    assert result.status is ModuleStatus.OK
    exposed = [finding for finding in result.findings if finding.type == "vuln.config.exposed_file"]
    assert len(exposed) == 2
    assert {finding.asset_key for finding in exposed} == {
        "https://www.example.com/.env",
        "https://www.example.com/.git/config",
    }
    assert result.metrics["exposed_files"] == 2
    assert any(finding.severity is Severity.HIGH for finding in exposed) is False


async def test_config_analysis_skips_without_evidence() -> None:
    result = await ConfigAnalysisModule().run(_context(), ConfigAnalysisConfig())

    assert result.status is ModuleStatus.SKIPPED
    assert result.findings == ()


async def test_config_analysis_respects_toggles() -> None:
    asset = _url(
        "https://www.example.com/",
        missing_security_headers=["x-frame-options"],
    )
    config = ConfigAnalysisConfig(
        check_headers=False,
        check_tls=False,
        check_exposed_files=False,
    )
    result = await ConfigAnalysisModule().run(_context((asset,)), config)
    assert result.status is ModuleStatus.SKIPPED
