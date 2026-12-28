"""Storage, migration, deduplication, and audit tests."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reconforge.core.errors import MigrationError, ScanNotFound, WorkspaceExists
from reconforge.core.ids import new_id
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import (
    AssetKind,
    Confidence,
    ModuleCategory,
    ScanStatus,
    Severity,
)
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.storage import (
    AssetRecord,
    AuditLog,
    FindingRecord,
    ReportRecord,
    ScanCheckpoint,
    ScanRecord,
    Storage,
    WorkspaceRecord,
)
from reconforge.storage.database import Database


def _workspace(slug: str = "acme") -> WorkspaceRecord:
    now = utc_now()
    return WorkspaceRecord(
        id=new_id("ws"),
        name="Acme Lab",
        slug=slug,
        created_at=now,
        updated_at=now,
        scope_json={"allow": {"domains": ["example.com"]}},
        scope_digest="a" * 64,
        authorization_ref="TICKET-42",
    )


def _scan(workspace_id: str, *, scan_id: str | None = None) -> ScanRecord:
    return ScanRecord(
        id=scan_id or new_id("scan"),
        workspace_id=workspace_id,
        command="scan",
        profile="safe",
        target="example.com",
        status=ScanStatus.RUNNING,
        started_at=utc_now(),
        profile_json={"name": "safe"},
        scope_digest="a" * 64,
        authorization_ref="TICKET-42",
    )


def _module_result(
    *,
    module: str = "recon.dns",
    assets: tuple[Asset, ...] = (),
    findings: tuple[Finding, ...] = (),
) -> ModuleResult:
    started = utc_now()
    finished = utc_now()
    return ModuleResult.ok(
        module=module,
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=started,
        finished_at=finished,
        assets=assets,
        findings=findings,
        metrics={"requests": 3},
    )


@pytest.fixture
def storage(tmp_path: Path) -> Storage:
    state = tmp_path / "state"
    instance = Storage.open(
        state / "reconforge.db",
        audit_log=AuditLog(state / "audit.jsonl"),
    )
    try:
        yield instance
    finally:
        instance.close()


async def test_open_creates_schema_and_safety_pragmas(storage: Storage) -> None:
    assert storage.schema_version == 2

    database = storage._database
    assert database.query_one("PRAGMA journal_mode")[0] == "wal"
    assert database.query_one("PRAGMA foreign_keys")[0] == 1
    if os.name == "posix":
        assert storage.path.stat().st_mode & 0o777 == 0o600


async def test_workspace_create_fetch_and_list(storage: Storage) -> None:
    record = _workspace()
    created = await storage.create_workspace(record)

    assert created == record
    assert await storage.get_workspace(record.id) == record
    assert await storage.get_workspace_by_slug("acme") == record
    assert await storage.list_workspaces() == (record,)

    with pytest.raises(WorkspaceExists):
        await storage.create_workspace(_workspace())


async def test_workspace_scope_update_and_delete_cascade(storage: Storage) -> None:
    record = await storage.create_workspace(_workspace())
    scan = await storage.create_scan(_scan(record.id))

    updated = await storage.update_workspace_scope(
        record.id,
        scope={"allow": {"domains": ["example.org"]}},
        scope_digest="b" * 64,
        authorization_ref="TICKET-43",
    )
    assert updated.scope_digest == "b" * 64
    assert updated.authorization_ref == "TICKET-43"

    assert await storage.delete_workspace(record.id) is True
    assert await storage.get_workspace(record.id) is None
    assert await storage.get_scan(scan.id) is None

    database = storage._database
    assert database.query_one("SELECT COUNT(*) FROM workspaces")[0] == 0
    assert database.query_one("SELECT COUNT(*) FROM scans")[0] == 0


async def test_scan_lifecycle_and_checkpoint(storage: Storage) -> None:
    workspace = await storage.create_workspace(_workspace())
    scan = await storage.create_scan(_scan(workspace.id))

    checkpoint = ScanCheckpoint(completed=("recon.dns",), assets=2, findings=1)
    await storage.save_checkpoint(scan.id, checkpoint)

    fetched = await storage.require_scan(scan.id)
    assert fetched.checkpoint == checkpoint
    assert fetched.status is ScanStatus.RUNNING

    await storage.finish_scan(scan.id, ScanStatus.COMPLETED)
    finished = await storage.require_scan(scan.id)
    assert finished.status is ScanStatus.COMPLETED
    assert finished.finished_at is not None
    assert await storage.list_scans(workspace.id) == (finished,)

    with pytest.raises(ScanNotFound):
        await storage.finish_scan("scan_missing", ScanStatus.FAILED)


async def test_module_result_persistence_deduplicates(storage: Storage) -> None:
    workspace = await storage.create_workspace(_workspace())
    scan = await storage.create_scan(_scan(workspace.id))

    domain = Asset.create(AssetKind.DOMAIN, "example.com")
    subdomain = Asset.create(AssetKind.SUBDOMAIN, "api.example.com")
    finding = Finding(
        module="recon.dns",
        type="dns.record",
        title="A record",
        description="The domain resolves",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key="example.com",
        evidence={"record": "A"},
        tags=("dns",),
    )

    first = _module_result(assets=(domain,), findings=(finding,))
    counts = await storage.persist_module_result(
        workspace_id=workspace.id, scan_id=scan.id, result=first
    )
    assert counts.assets == 1
    assert counts.findings == 1

    second = _module_result(assets=(domain, subdomain), findings=(finding,))
    counts = await storage.persist_module_result(
        workspace_id=workspace.id, scan_id=scan.id, result=second
    )
    assert counts.assets == 2
    assert counts.findings == 1

    assets = await storage.list_assets(workspace.id)
    assert {asset.normalized for asset in assets} == {"example.com", "api.example.com"}

    findings = await storage.list_findings(workspace.id, scan_id=scan.id)
    assert len(findings) == 1
    assert findings[0].asset_id == next(
        asset.id for asset in assets if asset.normalized == "example.com"
    )
    assert findings[0].finding.tags == ("dns",)

    runs = await storage.list_module_runs(scan.id)
    assert len(runs) == 1
    assert runs[0].module == "recon.dns"
    assert runs[0].metrics["requests"] == 3


async def test_audit_is_written_to_sqlite_and_jsonl(storage: Storage, tmp_path: Path) -> None:
    first = await storage.record_audit(
        "scan.started",
        workspace_id="ws_1",
        scan_id="scan_1",
        target="https://example.com/?token=abc123",
        detail={"api_key": "secret", "module": "recon.dns"},
    )
    second = await storage.record_audit("scan.completed", workspace_id="ws_1", scan_id="scan_1")

    rows = await storage.list_audit(scan_id="scan_1")
    assert [row.action for row in rows] == ["scan.completed", "scan.started"]
    assert rows[1].id == first.id
    assert rows[0].id == second.id
    assert rows[1].detail["api_key"] == "***"

    audit_file = tmp_path / "state" / "audit.jsonl"
    text = audit_file.read_text(encoding="utf-8")
    assert '"action":"scan.started"' in text
    assert "secret" not in text
    assert "abc123" not in text
    assert '"api_key":"***"' in text

    parsed = AuditLog(audit_file).read()
    assert [record.action for record in parsed] == ["scan.started", "scan.completed"]


async def test_audit_file_is_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("workspace.created")
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


async def test_newer_schema_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "reconforge.db"
    storage = Storage.open(path)
    storage.close()

    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 999")
    connection.commit()
    connection.close()

    with pytest.raises(MigrationError, match="newer than this build"):
        Storage.open(path)


def test_invalid_migration_name_is_rejected(tmp_path: Path) -> None:
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "one.sql").write_text("SELECT 1;", encoding="utf-8")

    database = Database(tmp_path / "reconforge.db", migrations_dir=migrations)
    with pytest.raises(MigrationError, match="invalid migration file name"):
        database.migration_files()


async def test_list_pagination_and_severity_order(storage: Storage) -> None:
    workspace = await storage.create_workspace(_workspace())
    scan_a = await storage.create_scan(
        ScanRecord(
            id=new_id("scan"),
            workspace_id=workspace.id,
            command="scan",
            profile="safe",
            target="example.com",
            status=ScanStatus.COMPLETED,
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            finished_at=datetime(2026, 1, 1, 0, 5, tzinfo=UTC),
            scope_digest="a" * 64,
        )
    )
    scan_b = await storage.create_scan(
        ScanRecord(
            id=new_id("scan"),
            workspace_id=workspace.id,
            command="scan",
            profile="safe",
            target="example.com",
            status=ScanStatus.COMPLETED,
            started_at=datetime(2026, 1, 2, tzinfo=UTC),
            finished_at=datetime(2026, 1, 2, 0, 5, tzinfo=UTC),
            scope_digest="a" * 64,
        )
    )
    assert await storage.count_scans(workspace.id) == 2
    assert [scan.id for scan in await storage.list_scans(workspace.id, limit=1, offset=0)] == [
        scan_b.id
    ]
    assert [scan.id for scan in await storage.list_scans(workspace.id, limit=1, offset=1)] == [
        scan_a.id
    ]

    assets = (
        Asset.create(AssetKind.DOMAIN, "example.com"),
        Asset.create(AssetKind.HOST, "api.example.com"),
        Asset.create(AssetKind.SUBDOMAIN, "www.example.com"),
    )
    findings = tuple(
        Finding(
            module="test.module",
            type=f"test.{severity.value}",
            title=f"{severity.value} finding",
            description="test",
            severity=severity,
            confidence=Confidence.HIGH,
        )
        for severity in (
            Severity.INFO,
            Severity.LOW,
            Severity.CRITICAL,
            Severity.MEDIUM,
            Severity.HIGH,
        )
    )
    started = datetime(2026, 1, 1, tzinfo=UTC)
    result = ModuleResult.ok(
        module="test.module",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=started,
        finished_at=started + timedelta(seconds=10),
        assets=assets,
        findings=findings,
    )
    await storage.persist_module_result(
        workspace_id=workspace.id,
        scan_id=scan_a.id,
        result=result,
    )

    all_assets = await storage.list_assets(workspace.id)
    assert [asset.kind for asset in all_assets] == [
        AssetKind.DOMAIN,
        AssetKind.HOST,
        AssetKind.SUBDOMAIN,
    ]
    paged_assets: list[AssetRecord] = []
    for offset in range(3):
        paged_assets.extend(await storage.list_assets(workspace.id, limit=1, offset=offset))
    assert paged_assets == list(all_assets)
    assert len(await storage.list_assets(workspace.id, limit=2, offset=2)) == 1
    assert await storage.list_assets(workspace.id, limit=2, offset=10) == ()

    all_findings = await storage.list_findings(workspace.id)
    assert [record.finding.severity for record in all_findings] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]
    paged_findings: list[FindingRecord] = []
    for offset in range(5):
        paged_findings.extend(await storage.list_findings(workspace.id, limit=1, offset=offset))
    assert paged_findings == list(all_findings)
    assert await storage.count_assets(workspace.id) == 3
    assert await storage.count_findings(workspace.id) == 5


async def test_list_assets_for_scan_uses_sources_and_deduplicates(storage: Storage) -> None:
    workspace = await storage.create_workspace(_workspace())
    scan_a = await storage.create_scan(_scan(workspace.id))
    scan_b = await storage.create_scan(_scan(workspace.id))

    domain = Asset.create(AssetKind.DOMAIN, "example.com")
    sub = Asset.create(AssetKind.SUBDOMAIN, "api.example.com")
    host = Asset.create(AssetKind.HOST, "www.example.com")
    first = _module_result(module="module.one", assets=(domain, sub))
    second = _module_result(module="module.two", assets=(domain,))
    third = _module_result(module="module.three", assets=(sub, host))
    await storage.persist_module_result(workspace_id=workspace.id, scan_id=scan_a.id, result=first)
    await storage.persist_module_result(workspace_id=workspace.id, scan_id=scan_a.id, result=second)
    await storage.persist_module_result(workspace_id=workspace.id, scan_id=scan_b.id, result=third)

    scan_a_assets = await storage.list_assets_for_scan(scan_a.id)
    assert [(asset.kind, asset.normalized) for asset in scan_a_assets] == [
        (AssetKind.DOMAIN, "example.com"),
        (AssetKind.SUBDOMAIN, "api.example.com"),
    ]
    scan_b_assets = await storage.list_assets_for_scan(scan_b.id)
    assert [(asset.kind, asset.normalized) for asset in scan_b_assets] == [
        (AssetKind.HOST, "www.example.com"),
        (AssetKind.SUBDOMAIN, "api.example.com"),
    ]
    assert len(await storage.list_assets_for_scan(scan_a.id, limit=1, offset=1)) == 1


async def test_report_registry_round_trip_and_pagination(storage: Storage) -> None:
    workspace = await storage.create_workspace(_workspace())
    scan = await storage.create_scan(_scan(workspace.id))
    first = ReportRecord(
        id=new_id("rep"),
        workspace_id=workspace.id,
        scan_id=scan.id,
        format="json",
        path="/var/reports/report-1.json",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    second = ReportRecord(
        id=new_id("rep"),
        workspace_id=workspace.id,
        scan_id=scan.id,
        format="markdown",
        path="/var/reports/report-2.md",
        created_at=datetime(2026, 1, 2, tzinfo=UTC),
    )
    third = ReportRecord(
        id=new_id("rep"),
        workspace_id=workspace.id,
        scan_id=None,
        format="comparison-json",
        path="/var/reports/comparison.json",
        created_at=datetime(2026, 1, 3, tzinfo=UTC),
    )
    await storage.create_report(first)
    await storage.create_report(second)
    await storage.create_report(third)

    assert await storage.get_report(first.id) == first
    assert await storage.get_report("rep_missing") is None
    assert await storage.list_reports(workspace.id) == (third, second, first)
    assert await storage.list_reports(workspace.id, limit=1, offset=1) == (second,)


async def test_cleanup_dry_run_apply_and_vacuum(storage: Storage) -> None:
    now = datetime(2026, 3, 1, tzinfo=UTC)
    old = now - timedelta(days=60)
    recent = now - timedelta(days=5)
    workspace = await storage.create_workspace(_workspace())

    old_scan = await storage.create_scan(
        ScanRecord(
            id=new_id("scan"),
            workspace_id=workspace.id,
            command="scan",
            profile="safe",
            target="example.com",
            status=ScanStatus.COMPLETED,
            started_at=old - timedelta(hours=1),
            finished_at=old,
            scope_digest="a" * 64,
        )
    )
    running_old_scan = await storage.create_scan(
        ScanRecord(
            id=new_id("scan"),
            workspace_id=workspace.id,
            command="scan",
            profile="safe",
            target="example.com",
            status=ScanStatus.RUNNING,
            started_at=old - timedelta(hours=1),
            scope_digest="a" * 64,
        )
    )
    recent_scan = await storage.create_scan(
        ScanRecord(
            id=new_id("scan"),
            workspace_id=workspace.id,
            command="scan",
            profile="safe",
            target="example.com",
            status=ScanStatus.COMPLETED,
            started_at=recent - timedelta(hours=1),
            finished_at=recent,
            scope_digest="a" * 64,
        )
    )

    old_result = ModuleResult.ok(
        module="old.module",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=old - timedelta(seconds=5),
        finished_at=old,
        assets=(Asset.create(AssetKind.DOMAIN, "old.example.com"),),
        findings=(
            Finding(
                module="old.module",
                type="old.finding",
                title="Old finding",
                description="old",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                asset_key="old.example.com",
            ),
        ),
    )
    recent_result = ModuleResult.ok(
        module="recent.module",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=recent - timedelta(seconds=5),
        finished_at=recent,
        assets=(Asset.create(AssetKind.DOMAIN, "new.example.com"),),
        findings=(
            Finding(
                module="recent.module",
                type="recent.finding",
                title="Recent finding",
                description="recent",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                asset_key="new.example.com",
            ),
        ),
    )
    await storage.persist_module_result(
        workspace_id=workspace.id, scan_id=old_scan.id, result=old_result
    )
    await storage.persist_module_result(
        workspace_id=workspace.id, scan_id=recent_scan.id, result=recent_result
    )

    old_report = ReportRecord(
        id=new_id("rep"),
        workspace_id=workspace.id,
        scan_id=old_scan.id,
        format="json",
        path="/var/reports/old-report.json",
        created_at=old,
    )
    recent_report = ReportRecord(
        id=new_id("rep"),
        workspace_id=workspace.id,
        scan_id=recent_scan.id,
        format="json",
        path="/var/reports/recent-report.json",
        created_at=recent,
    )
    await storage.create_report(old_report)
    await storage.create_report(recent_report)

    await storage.put_cached_payload("provider", "expired", {"v": 1}, ttl_s=10, now=old)
    await storage.put_cached_payload("provider", "fresh", {"v": 2}, ttl_s=3600, now=now)
    audit = await storage.record_audit("cleanup.marker", workspace_id=workspace.id)

    preview = await storage.cleanup_workspace(
        workspace.id, older_than_days=30, now=now, dry_run=True
    )
    assert preview.dry_run is True
    assert preview.scans == 1
    assert preview.assets == 1
    assert preview.findings == 1
    assert preview.reports == 1
    assert preview.report_paths == ("/var/reports/old-report.json",)
    assert preview.cache_entries == 1
    assert await storage.get_scan(old_scan.id) is not None
    assert await storage.get_cached_payload("provider", "expired", now=old) is not None

    applied = await storage.cleanup_workspace(
        workspace.id, older_than_days=30, now=now, dry_run=False
    )
    assert applied.dry_run is False
    assert applied.scans == 1
    assert applied.assets == 1
    assert applied.findings == 1
    assert applied.reports == 1
    assert applied.cache_entries == 1

    scans = await storage.list_scans(workspace.id)
    assert {scan.id for scan in scans} == {running_old_scan.id, recent_scan.id}
    assets = await storage.list_assets(workspace.id)
    assert {asset.normalized for asset in assets} == {"new.example.com"}
    findings = await storage.list_findings(workspace.id)
    assert [record.finding.title for record in findings] == ["Recent finding"]
    assert [report.id for report in await storage.list_reports(workspace.id)] == [recent_report.id]
    assert await storage.get_cached_payload("provider", "expired", now=now) is None
    assert await storage.get_cached_payload("provider", "fresh", now=now) == {"v": 2}
    audit_rows = await storage.list_audit(workspace_id=workspace.id)
    assert any(row.id == audit.id for row in audit_rows)

    await storage.vacuum()
    assert await storage.count_assets(workspace.id) == 1
