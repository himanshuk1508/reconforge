"""Scan engine lifecycle, persistence, checkpointing, and resumption tests."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import pytest

from reconforge.config.loader import AppPaths
from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.engine import ScanEngine, ScanRequest, _merge_known_asset
from reconforge.core.errors import (
    AuthorizationRequired,
    ProfileError,
    RequestTimeout,
    ScanStateError,
)
from reconforge.core.ids import new_id
from reconforge.core.profiles import Profile
from reconforge.core.registry import ModuleRegistry
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import (
    AssetKind,
    Confidence,
    ModuleCategory,
    ModuleStatus,
    ScanStatus,
    Severity,
)
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.net.client import ScopedHttpClient
from reconforge.storage import AuditLog, Storage, WorkspaceRecord
from tests.support import make_guard, make_scope


@dataclass
class ProbeConfig:
    label: str = "default"


SEEN_CONTEXT: list[tuple[str | None, str | None]] = []
SEEN_KNOWN: list[tuple[str, ...]] = []
SEEN_SOURCES: list[dict[str, tuple[str, ...]]] = []
FLAKY_CALLS = 0
CANCEL_STARTED = asyncio.Event()


class PassiveDns(BaseModule[ProbeConfig]):
    name = "Passive DNS"
    slug = "passive.dns"
    description = "Fake passive DNS module."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        SEEN_CONTEXT.append((ctx.workspace, ctx.scan_id))
        assert ctx.sink is not None
        ctx.sink.emit_asset(
            Asset.create(
                AssetKind.SUBDOMAIN,
                "stream.example.com",
                attributes={"source": self.slug},
            )
        )
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
            assets=(Asset.create(AssetKind.DOMAIN, "example.com"),),
            findings=(
                Finding(
                    module=self.slug,
                    type="dns.a",
                    title="A record",
                    description="The domain resolves.",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key="example.com",
                    tags=("dns",),
                ),
            ),
            metrics={"requests": 1},
        )


class DuplicateProbe(BaseModule[ProbeConfig]):
    name = "Duplicate Probe"
    slug = "passive.duplicate"
    description = "Emits a host already seen by another passive module."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
            assets=(
                Asset.create(
                    AssetKind.SUBDOMAIN,
                    "stream.example.com",
                    attributes={"source": self.slug},
                ),
            ),
        )


class ActiveProbe(BaseModule[ProbeConfig]):
    name = "Active Probe"
    slug = "active.probe"
    description = "Fake active HTTP probe."
    category = ModuleCategory.ACTIVE
    config_type = ProbeConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        assert config.label in {"default", "profile", "override"}
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
            assets=(Asset.create(AssetKind.URL, "https://example.com/"),),
            metrics={"status": 200},
        )


class FailingModule(BaseModule[ProbeConfig]):
    name = "Failing Probe"
    slug = "active.fail"
    description = "Always fails with a transient error."
    category = ModuleCategory.ACTIVE
    config_type = ProbeConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        raise RequestTimeout("upstream took too long")


class FlakyModule(BaseModule[ProbeConfig]):
    name = "Flaky Probe"
    slug = "passive.flaky"
    description = "Fails once, then succeeds."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        global FLAKY_CALLS
        FLAKY_CALLS += 1
        if FLAKY_CALLS == 1:
            raise RequestTimeout("temporary")
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
            assets=(Asset.create(AssetKind.SUBDOMAIN, "api.example.com"),),
        )


class SlowModule(BaseModule[ProbeConfig]):
    name = "Slow Probe"
    slug = "passive.slow"
    description = "Sleeps until the timeout fires."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        await asyncio.sleep(2)
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
        )


class CancelModule(BaseModule[ProbeConfig]):
    name = "Cancel Probe"
    slug = "passive.cancel"
    description = "Waits until the scan is cancelled."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        CANCEL_STARTED.set()
        await asyncio.sleep(5)
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
        )


class BadContractModule(BaseModule[ProbeConfig]):
    name = "Bad Contract"
    slug = "passive.bad"
    description = "Returns another module's slug."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        now = utc_now()
        return ModuleResult.ok(
            module="wrong.module",
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
        )


class KnownAssetsProbe(BaseModule[ProbeConfig]):
    name = "Known Assets Probe"
    slug = "active.known"
    description = "Records assets emitted by earlier phases."
    category = ModuleCategory.ACTIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        SEEN_KNOWN.append(tuple(sorted(asset.value for asset in ctx.known_assets)))
        SEEN_SOURCES.append(
            {
                asset.value: tuple(
                    str(source) for source in asset.attributes.get("module_sources", ())
                )
                for asset in ctx.known_assets
            }
        )
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
        )


class SameCategorySource(BaseModule[ProbeConfig]):
    name = "Same-category source"
    slug = "active.alpha"
    description = "Emits a service asset for a dependent same-category module."
    category = ModuleCategory.ACTIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
            assets=(
                Asset.create(
                    AssetKind.SERVICE,
                    "example.com:443/tcp",
                    attributes={"source": self.slug},
                ),
            ),
        )


class SameCategoryDependent(BaseModule[ProbeConfig]):
    name = "Same-category dependent"
    slug = "active.omega"
    description = "Records assets from a declared same-category dependency."
    category = ModuleCategory.ACTIVE
    config_type = ProbeConfig
    requires_network = True
    dependencies = ("active.alpha",)

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        SEEN_KNOWN.append(tuple(sorted(asset.value for asset in ctx.known_assets)))
        now = utc_now()
        return ModuleResult.ok(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            finished_at=now,
        )


class SkippedModule(BaseModule[ProbeConfig]):
    name = "Skipped"
    slug = "passive.skipped"
    description = "Reports that a dependency is missing."
    category = ModuleCategory.PASSIVE
    config_type = ProbeConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ProbeConfig) -> ModuleResult:
        now = utc_now()
        return ModuleResult.skipped(
            module=self.slug,
            category=self.category,
            target="example.com",
            started_at=now,
            note="optional tool is missing",
        )


@pytest.fixture(autouse=True)
def reset_module_state() -> None:
    SEEN_CONTEXT.clear()
    SEEN_KNOWN.clear()
    SEEN_SOURCES.clear()
    global FLAKY_CALLS
    FLAKY_CALLS = 0
    CANCEL_STARTED.clear()


def _registry() -> ModuleRegistry:
    return ModuleRegistry(
        [
            PassiveDns,
            DuplicateProbe,
            ActiveProbe,
            FailingModule,
            FlakyModule,
            SlowModule,
            CancelModule,
            BadContractModule,
            KnownAssetsProbe,
            SkippedModule,
        ]
    )


def _profile(
    modules: Sequence[str],
    *,
    requires_authorization: bool = False,
    retries: int = 0,
    module_timeout_s: float = 5,
    options: dict[str, dict[str, object]] | None = None,
) -> Profile:
    return Profile.from_mapping(
        {
            "version": 1,
            "name": "test-profile",
            "description": "Engine test profile.",
            "modules": list(modules),
            "options": options or {},
            "limits": {
                "retries": retries,
                "module_timeout_s": module_timeout_s,
                "max_concurrency": 2,
            },
            "requires_authorization": requires_authorization,
        }
    )


def _context(*, offline: bool = False, cancel: CancellationToken | None = None) -> ExecutionContext:
    guard, resolver = make_guard(make_scope())
    return ExecutionContext(
        config=AppConfig(offline=offline),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=resolver,
        cancel=cancel or CancellationToken(),
        logger=logging.getLogger("test.engine"),
    )


def _paths(tmp_path: Path) -> AppPaths:
    data = tmp_path / "data"
    state = tmp_path / "state"
    return AppPaths(
        config_dir=tmp_path / "config",
        config_file=tmp_path / "config" / "config.yml",
        data_dir=data,
        db_path=data / "reconforge.db",
        cache_dir=tmp_path / "cache",
        state_dir=state,
        log_dir=state / "logs",
    )


@pytest.fixture
def storage(tmp_path: Path):
    paths = _paths(tmp_path)
    instance = Storage.open(
        paths.db_path,
        audit_log=AuditLog(paths.state_dir / "audit.jsonl"),
    )
    try:
        yield instance
    finally:
        instance.close()


async def _workspace(storage: Storage, scope) -> WorkspaceRecord:
    now = utc_now()
    return await storage.create_workspace(
        WorkspaceRecord(
            id=new_id("ws"),
            name="Engine Lab",
            slug="engine-lab",
            created_at=now,
            updated_at=now,
            scope_json=scope.to_dict(),
            scope_digest=scope.digest,
            authorization_ref=scope.authorization_reference,
        )
    )


async def test_run_persists_results_audit_and_checkpoint(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    request = ScanRequest(
        workspace_id=workspace.id,
        workspace_slug=workspace.slug,
        target="example.com",
        profile=_profile(
            ["passive.dns", "active.probe"],
            requires_authorization=True,
            options={"active.probe": {"label": "profile"}},
        ),
        scope=scope,
        authorized=True,
        module_options={"active.probe": {"label": "override"}},
    )

    summary = await engine.run(request, _context())

    assert summary.status is ScanStatus.COMPLETED
    # domain + streamed subdomain from passive.dns, plus one URL from active.probe
    assert summary.assets == 3
    assert summary.findings == 1
    assert [module.status for module in summary.modules] == [ModuleStatus.OK, ModuleStatus.OK]
    assert [(workspace.slug, summary.scan_id)] == SEEN_CONTEXT

    scan = await storage.require_scan(summary.scan_id)
    assert scan.status is ScanStatus.COMPLETED
    assert scan.checkpoint.completed == ("passive.dns", "active.probe")
    assert scan.checkpoint.assets == 3
    assert scan.checkpoint.findings == 1

    runs = await storage.list_module_runs(summary.scan_id)
    assert [run.module for run in runs] == ["passive.dns", "active.probe"]

    audit = await storage.list_audit(workspace_id=workspace.id)
    actions = {record.action for record in audit}
    assert {
        "authorization.confirmed",
        "scan.started",
        "module.completed",
        "scan.completed",
    } <= actions


async def test_engine_injects_earlier_phase_assets(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())

    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.dns", "active.known"]),
            scope=scope,
        ),
        _context(),
    )

    assert summary.status is ScanStatus.COMPLETED
    assert SEEN_KNOWN == [("example.com", "stream.example.com")]


async def test_engine_splits_same_category_dependencies(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(
        storage,
        ModuleRegistry([SameCategorySource, SameCategoryDependent]),
    )

    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["active.alpha", "active.omega"]),
            scope=scope,
        ),
        _context(),
    )

    assert summary.status is ScanStatus.COMPLETED
    assert SEEN_KNOWN == [("example.com:443/tcp",)]


def test_merge_known_asset_keeps_later_attributes() -> None:
    early = Asset.create(
        AssetKind.SERVICE,
        "example.com:443/tcp",
        attributes={"source": "active.ports", "port": 443, "address": "93.184.216.34"},
    )
    late = Asset.create(
        AssetKind.SERVICE,
        "example.com:443/tcp",
        attributes={
            "source": "active.services",
            "service": "https",
            "http_scheme": "https",
        },
    )

    merged = _merge_known_asset(early, late)

    assert merged.in_scope is True
    assert merged.attributes["service"] == "https"
    assert merged.attributes["http_scheme"] == "https"
    assert merged.attributes["port"] == 443
    assert merged.attributes["address"] == "93.184.216.34"
    assert merged.attributes["module_sources"] == ["active.ports", "active.services"]


async def test_engine_merges_asset_sources_across_modules(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())

    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.dns", "passive.duplicate", "active.known"]),
            scope=scope,
        ),
        _context(),
    )

    assert summary.status is ScanStatus.COMPLETED
    assert SEEN_SOURCES[-1]["stream.example.com"] == (
        "passive.dns",
        "passive.duplicate",
    )


async def test_run_records_scope_denial_audit(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    request = ScanRequest(
        workspace_id=workspace.id,
        workspace_slug=workspace.slug,
        target="example.com",
        profile=_profile(["active.probe"], requires_authorization=True),
        scope=scope,
        authorized=False,
    )

    with pytest.raises(AuthorizationRequired):
        await engine.run(request, _context())

    assert await storage.list_scans(workspace.id) == ()
    audit = await storage.list_audit(workspace_id=workspace.id)
    assert [record.action for record in audit] == ["authorization.denied"]


async def test_partial_and_failed_scan_status(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())

    partial = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(
                ["passive.dns", "active.fail"],
                requires_authorization=True,
            ),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )
    assert partial.status is ScanStatus.PARTIAL
    assert partial.modules[-1].status is ModuleStatus.ERROR
    assert partial.modules[-1].error == "upstream took too long"

    failed = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["active.fail"], requires_authorization=True),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )
    assert failed.status is ScanStatus.FAILED
    assert failed.error is not None
    assert failed.error["code"] == "scan.modules_failed"


async def test_resume_skips_completed_modules(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    profile = _profile(["passive.dns", "passive.flaky"])

    first = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=profile,
            scope=scope,
            authorized=True,
        ),
        _context(),
    )
    assert first.status is ScanStatus.PARTIAL
    assert first.modules[0].status is ModuleStatus.OK
    assert first.modules[1].status is ModuleStatus.ERROR
    assert FLAKY_CALLS == 1

    resumed = await engine.resume(first.scan_id, _context(), authorized=True)

    assert resumed.status is ScanStatus.COMPLETED
    assert [module.module for module in resumed.modules] == ["passive.flaky"]
    assert FLAKY_CALLS == 2
    scan = await storage.require_scan(first.scan_id)
    assert scan.status is ScanStatus.COMPLETED
    assert scan.checkpoint.completed == ("passive.dns", "passive.flaky")


async def test_resume_rejects_completed_scan(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.dns"]),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )

    with pytest.raises(ScanStateError, match="cannot be resumed"):
        await engine.resume(summary.scan_id, _context(), authorized=True)


async def test_module_timeout_is_recorded_as_an_error(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.slow"], module_timeout_s=1),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )

    assert summary.status is ScanStatus.FAILED
    assert summary.modules[0].status is ModuleStatus.ERROR
    assert summary.modules[0].error is not None
    assert "timed out" in summary.modules[0].error

    runs = await storage.list_module_runs(summary.scan_id)
    assert runs[0].status == "error"
    assert runs[0].error is not None
    assert runs[0].error["errors"][0]["code"] == "network.timeout"


async def test_cancellation_marks_scan_cancelled(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    token = CancellationToken()

    runner = asyncio.create_task(
        engine.run(
            ScanRequest(
                workspace_id=workspace.id,
                workspace_slug=workspace.slug,
                target="example.com",
                profile=_profile(["passive.cancel"]),
                scope=scope,
                authorized=True,
            ),
            _context(cancel=token),
        )
    )
    await asyncio.wait_for(CANCEL_STARTED.wait(), timeout=1)
    token.cancel("operator interrupt")

    summary = await runner

    assert summary.status is ScanStatus.CANCELLED
    assert summary.modules[0].status is ModuleStatus.SKIPPED
    scan = await storage.require_scan(summary.scan_id)
    assert scan.status is ScanStatus.CANCELLED
    assert scan.checkpoint.completed == ()


async def test_contract_violation_is_a_module_error(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())

    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.bad"]),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )

    assert summary.status is ScanStatus.FAILED
    assert summary.modules[0].error is not None
    assert (
        "another module" in summary.modules[0].error or "wrong.module" in summary.modules[0].error
    )


async def test_skipped_module_produces_partial_status(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())

    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.skipped"]),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )

    assert summary.status is ScanStatus.PARTIAL
    assert summary.modules[0].status is ModuleStatus.SKIPPED


async def test_offline_profile_with_only_network_modules_is_rejected(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())

    with pytest.raises(ProfileError, match="no runnable modules"):
        await engine.run(
            ScanRequest(
                workspace_id=workspace.id,
                workspace_slug=workspace.slug,
                target="example.com",
                profile=_profile(["passive.dns"]),
                scope=scope,
                authorized=True,
            ),
            _context(offline=True),
        )


async def test_summary_serialisation(storage: Storage) -> None:
    scope = make_scope()
    workspace = await _workspace(storage, scope)
    engine = ScanEngine(storage, _registry())
    summary = await engine.run(
        ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target="example.com",
            profile=_profile(["passive.dns"]),
            scope=scope,
            authorized=True,
        ),
        _context(),
    )

    payload = summary.to_dict()
    assert payload["scan_id"] == summary.scan_id
    assert payload["status"] == "completed"
    assert payload["modules"][0]["module"] == "passive.dns"
    assert payload["started_at"].endswith("Z")
