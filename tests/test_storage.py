"""Storage, migration, deduplication, and audit tests."""

from __future__ import annotations

import os
import sqlite3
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
from reconforge.storage import AuditLog, ScanCheckpoint, ScanRecord, Storage, WorkspaceRecord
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
    assert storage.schema_version == 1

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
