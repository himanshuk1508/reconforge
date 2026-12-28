"""Public storage facade.

Repositories are synchronous and single-purpose; this class exposes the small
asynchronous surface used by the engine and CLI. Every blocking call is pushed
through :func:`asyncio.to_thread`, and multi-table writes are wrapped in one
transaction.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from reconforge.core.errors import ScanNotFound, WorkspaceExists, WorkspaceNotFound
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import ModuleStatus, ScanStatus
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.storage import repositories as repo
from reconforge.storage.audit import AuditLog
from reconforge.storage.database import Database
from reconforge.storage.records import (
    AssetRecord,
    AuditRecord,
    FindingRecord,
    ModuleRunRecord,
    PersistedCounts,
    ReportRecord,
    ScanCheckpoint,
    ScanRecord,
    WorkspaceRecord,
    encode_json,
)
from reconforge.storage.retention import CleanupPlan, cleanup_workspace_database

_logger = logging.getLogger("reconforge.storage")


class Storage:
    """Async access to one workspace database."""

    def __init__(self, database: Database, *, audit_log: AuditLog | None = None) -> None:
        self._database = database
        self._audit_log = audit_log

    @classmethod
    def open(cls, path: Path, *, audit_log: AuditLog | None = None) -> Storage:
        database = Database(path)
        database.connect()
        return cls(database, audit_log=audit_log)

    @property
    def path(self) -> Path:
        return self._database.path

    @property
    def schema_version(self) -> int:
        return self._database.user_version()

    def close(self) -> None:
        self._database.close()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- workspaces ---------------------------------------------------------

    async def create_workspace(self, record: WorkspaceRecord) -> WorkspaceRecord:
        return await asyncio.to_thread(self._create_workspace, record)

    def _create_workspace(self, record: WorkspaceRecord) -> WorkspaceRecord:
        try:
            with self._database.transaction() as connection:
                repo.insert_workspace(connection, record)
        except sqlite3.IntegrityError as exc:
            raise WorkspaceExists(f"workspace slug already exists: {record.slug}") from exc
        return record

    async def get_workspace(self, workspace_id: str) -> WorkspaceRecord | None:
        return await asyncio.to_thread(repo.get_workspace, self._database.connection, workspace_id)

    async def get_workspace_by_slug(self, slug: str) -> WorkspaceRecord | None:
        return await asyncio.to_thread(repo.get_workspace_by_slug, self._database.connection, slug)

    async def require_workspace(self, slug: str) -> WorkspaceRecord:
        record = await self.get_workspace_by_slug(slug)
        if record is None:
            raise WorkspaceNotFound(f"workspace not found: {slug}")
        return record

    async def list_workspaces(self) -> tuple[WorkspaceRecord, ...]:
        return await asyncio.to_thread(repo.list_workspaces, self._database.connection)

    async def update_workspace_scope(
        self,
        workspace_id: str,
        *,
        scope: Mapping[str, Any],
        scope_digest: str,
        authorization_ref: str | None,
    ) -> WorkspaceRecord:
        record = await asyncio.to_thread(
            self._update_workspace_scope,
            workspace_id,
            dict(scope),
            scope_digest,
            authorization_ref,
        )
        if record is None:
            raise WorkspaceNotFound(f"workspace not found: {workspace_id}")
        return record

    def _update_workspace_scope(
        self,
        workspace_id: str,
        scope: dict[str, Any],
        scope_digest: str,
        authorization_ref: str | None,
    ) -> WorkspaceRecord | None:
        with self._database.transaction() as connection:
            return repo.update_workspace_scope(
                connection,
                workspace_id,
                scope=scope,
                scope_digest=scope_digest,
                authorization_ref=authorization_ref,
                updated_at=utc_now(),
            )

    async def delete_workspace(self, workspace_id: str) -> bool:
        return await asyncio.to_thread(self._delete_workspace, workspace_id)

    def _delete_workspace(self, workspace_id: str) -> bool:
        with self._database.transaction() as connection:
            return repo.delete_workspace(connection, workspace_id)

    # -- scans --------------------------------------------------------------

    async def create_scan(self, record: ScanRecord) -> ScanRecord:
        await asyncio.to_thread(self._create_scan, record)
        return record

    def _create_scan(self, record: ScanRecord) -> None:
        with self._database.transaction() as connection:
            repo.insert_scan(connection, record)

    async def get_scan(self, scan_id: str) -> ScanRecord | None:
        return await asyncio.to_thread(repo.get_scan, self._database.connection, scan_id)

    async def require_scan(self, scan_id: str) -> ScanRecord:
        record = await self.get_scan(scan_id)
        if record is None:
            raise ScanNotFound(f"scan not found: {scan_id}")
        return record

    async def list_scans(
        self, workspace_id: str, *, limit: int = 50, offset: int = 0
    ) -> tuple[ScanRecord, ...]:
        return await asyncio.to_thread(
            repo.list_scans,
            self._database.connection,
            workspace_id,
            limit=limit,
            offset=offset,
        )

    async def count_scans(self, workspace_id: str) -> int:
        return await asyncio.to_thread(repo.count_scans, self._database.connection, workspace_id)

    async def save_checkpoint(self, scan_id: str, checkpoint: ScanCheckpoint) -> None:
        await asyncio.to_thread(self._save_checkpoint, scan_id, checkpoint)

    def _save_checkpoint(self, scan_id: str, checkpoint: ScanCheckpoint) -> None:
        with self._database.transaction() as connection:
            if not repo.save_scan_checkpoint(connection, scan_id, checkpoint):
                raise ScanNotFound(f"scan not found: {scan_id}")

    async def finish_scan(
        self,
        scan_id: str,
        status: ScanStatus,
        *,
        finished_at: datetime | None = None,
        error: Mapping[str, Any] | None = None,
    ) -> None:
        await asyncio.to_thread(
            self._finish_scan,
            scan_id,
            status,
            finished_at or utc_now(),
            dict(error) if error else None,
        )

    def _finish_scan(
        self,
        scan_id: str,
        status: ScanStatus,
        finished_at: datetime,
        error: dict[str, Any] | None,
    ) -> None:
        with self._database.transaction() as connection:
            if not repo.update_scan_status(
                connection, scan_id, status, finished_at=finished_at, error=error
            ):
                raise ScanNotFound(f"scan not found: {scan_id}")

    async def reopen_scan(self, scan_id: str) -> None:
        await asyncio.to_thread(self._reopen_scan, scan_id)

    def _reopen_scan(self, scan_id: str) -> None:
        with self._database.transaction() as connection:
            if not repo.reopen_scan(connection, scan_id):
                raise ScanNotFound(f"scan not found: {scan_id}")

    async def list_module_runs(self, scan_id: str) -> tuple[ModuleRunRecord, ...]:
        return await asyncio.to_thread(repo.list_module_runs, self._database.connection, scan_id)

    # -- results ------------------------------------------------------------

    async def persist_module_result(
        self,
        *,
        workspace_id: str,
        scan_id: str,
        result: ModuleResult,
        assets: Sequence[Asset] = (),
        findings: Sequence[Finding] = (),
    ) -> PersistedCounts:
        return await asyncio.to_thread(
            self._persist_module_result,
            workspace_id,
            scan_id,
            result,
            tuple(assets),
            tuple(findings),
        )

    def _persist_module_result(
        self,
        workspace_id: str,
        scan_id: str,
        result: ModuleResult,
        extra_assets: tuple[Asset, ...],
        extra_findings: tuple[Finding, ...],
    ) -> PersistedCounts:
        unique_assets = {asset.dedupe_key: asset for asset in (*result.assets, *extra_assets)}
        unique_findings = {
            finding.dedupe_key: finding for finding in (*result.findings, *extra_findings)
        }

        with self._database.transaction() as connection:
            repo.upsert_module_run(
                connection,
                ModuleRunRecord(
                    id=f"{scan_id}:{result.module}",
                    scan_id=scan_id,
                    module=result.module,
                    category=result.category.value,
                    status=result.status.value,
                    started_at=result.started_at,
                    finished_at=result.finished_at,
                    metrics=dict(result.metrics),
                    error=_module_errors(result),
                ),
            )

            for asset in unique_assets.values():
                repo.upsert_asset(
                    connection,
                    workspace_id,
                    asset,
                    seen_at=result.finished_at,
                    scan_id=scan_id,
                    module=result.module,
                )

            for finding in unique_findings.values():
                asset_id = repo.find_asset_id(connection, workspace_id, finding.asset_key)
                repo.upsert_finding(
                    connection,
                    workspace_id,
                    finding,
                    seen_at=result.finished_at,
                    scan_id=scan_id,
                    asset_id=asset_id,
                )

        return PersistedCounts(assets=len(unique_assets), findings=len(unique_findings))

    async def list_assets(
        self,
        workspace_id: str,
        *,
        kind: str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> tuple[AssetRecord, ...]:
        return await asyncio.to_thread(
            repo.list_assets,
            self._database.connection,
            workspace_id,
            kind=kind,
            limit=limit,
            offset=offset,
        )

    async def list_assets_for_scan(
        self, scan_id: str, *, limit: int = 500, offset: int = 0
    ) -> tuple[AssetRecord, ...]:
        return await asyncio.to_thread(
            repo.list_assets_for_scan,
            self._database.connection,
            scan_id,
            limit=limit,
            offset=offset,
        )

    async def count_assets(self, workspace_id: str) -> int:
        return await asyncio.to_thread(repo.count_assets, self._database.connection, workspace_id)

    async def list_findings(
        self,
        workspace_id: str,
        *,
        scan_id: str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> tuple[FindingRecord, ...]:
        return await asyncio.to_thread(
            repo.list_findings,
            self._database.connection,
            workspace_id,
            scan_id=scan_id,
            limit=limit,
            offset=offset,
        )

    async def count_findings(self, workspace_id: str) -> int:
        return await asyncio.to_thread(repo.count_findings, self._database.connection, workspace_id)

    # -- reports ------------------------------------------------------------

    async def create_report(self, record: ReportRecord) -> ReportRecord:
        await asyncio.to_thread(self._create_report, record)
        return record

    def _create_report(self, record: ReportRecord) -> None:
        with self._database.transaction() as connection:
            repo.insert_report(connection, record)

    async def get_report(self, report_id: str) -> ReportRecord | None:
        return await asyncio.to_thread(repo.get_report, self._database.connection, report_id)

    async def list_reports(
        self, workspace_id: str, *, limit: int = 100, offset: int = 0
    ) -> tuple[ReportRecord, ...]:
        return await asyncio.to_thread(
            repo.list_reports,
            self._database.connection,
            workspace_id,
            limit=limit,
            offset=offset,
        )

    # -- retention ----------------------------------------------------------

    async def cleanup_workspace(
        self,
        workspace_id: str,
        *,
        older_than_days: int,
        now: datetime | None = None,
        dry_run: bool = True,
    ) -> CleanupPlan:
        return await asyncio.to_thread(
            self._cleanup_workspace,
            workspace_id,
            older_than_days,
            now or utc_now(),
            dry_run,
        )

    def _cleanup_workspace(
        self,
        workspace_id: str,
        older_than_days: int,
        now: datetime,
        dry_run: bool,
    ) -> CleanupPlan:
        if older_than_days < 1:
            raise ValueError("older_than_days must be at least 1")
        cutoff = now - timedelta(days=older_than_days)
        with self._database.transaction() as connection:
            if repo.get_workspace(connection, workspace_id) is None:
                raise WorkspaceNotFound(f"workspace not found: {workspace_id}")
            return cleanup_workspace_database(
                connection,
                workspace_id,
                older_than_days=older_than_days,
                cutoff=cutoff,
                now=now,
                dry_run=dry_run,
            )

    async def vacuum(self) -> None:
        await asyncio.to_thread(self._vacuum)

    def _vacuum(self) -> None:
        self._database.vacuum()

    # -- provider cache -----------------------------------------------------

    async def get_cached_payload(
        self,
        provider: str,
        cache_key: str,
        *,
        now: datetime | None = None,
    ) -> Any | None:
        raw = await asyncio.to_thread(
            repo.get_cache_payload,
            self._database.connection,
            provider,
            cache_key,
            now=now or utc_now(),
        )
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            _logger.warning(
                "ignoring malformed cached provider payload",
                extra={"provider": provider},
            )
            return None

    async def put_cached_payload(
        self,
        provider: str,
        cache_key: str,
        payload: Any,
        *,
        ttl_s: float,
        now: datetime | None = None,
    ) -> None:
        if ttl_s <= 0:
            return
        fetched_at = now or utc_now()
        await asyncio.to_thread(
            self._put_cached_payload,
            provider,
            cache_key,
            encode_json(payload),
            fetched_at,
            fetched_at + timedelta(seconds=ttl_s),
        )

    def _put_cached_payload(
        self,
        provider: str,
        cache_key: str,
        payload_json: str,
        fetched_at: datetime,
        expires_at: datetime,
    ) -> None:
        with self._database.transaction() as connection:
            repo.upsert_cache_payload(
                connection,
                provider,
                cache_key,
                payload_json=payload_json,
                fetched_at=fetched_at,
                expires_at=expires_at,
            )

    async def prune_provider_cache(self, *, now: datetime | None = None) -> int:
        return await asyncio.to_thread(self._prune_provider_cache, now or utc_now())

    def _prune_provider_cache(self, now: datetime) -> int:
        with self._database.transaction() as connection:
            return repo.delete_expired_cache(connection, now=now)

    # -- audit --------------------------------------------------------------

    async def record_audit(
        self,
        action: str,
        *,
        workspace_id: str | None = None,
        scan_id: str | None = None,
        actor: str | None = "operator",
        target: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        detail: dict[str, object] | None = None,
    ) -> AuditRecord:
        return await asyncio.to_thread(
            self._record_audit,
            action,
            workspace_id,
            scan_id,
            actor,
            target,
            decision,
            reason,
            detail,
        )

    def _record_audit(
        self,
        action: str,
        workspace_id: str | None,
        scan_id: str | None,
        actor: str | None,
        target: str | None,
        decision: str | None,
        reason: str | None,
        detail: dict[str, object] | None,
    ) -> AuditRecord:
        record = AuditLog.make_record(
            action,
            workspace_id=workspace_id,
            scan_id=scan_id,
            actor=actor,
            target=target,
            decision=decision,
            reason=reason,
            detail=detail,
        )
        with self._database.transaction() as connection:
            record_id = repo.insert_audit(connection, record)
        stored = AuditRecord(
            id=record_id,
            ts=record.ts,
            workspace_id=record.workspace_id,
            scan_id=record.scan_id,
            actor=record.actor,
            action=record.action,
            target=record.target,
            decision=record.decision,
            reason=record.reason,
            detail=record.detail,
        )
        if self._audit_log is not None:
            self._audit_log.write(stored)
        return stored

    async def list_audit(
        self,
        *,
        scan_id: str | None = None,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> tuple[AuditRecord, ...]:
        return await asyncio.to_thread(
            repo.list_audit,
            self._database.connection,
            scan_id=scan_id,
            workspace_id=workspace_id,
            limit=limit,
        )


def _module_errors(result: ModuleResult) -> dict[str, Any] | None:
    if result.status is not ModuleStatus.ERROR and not result.errors:
        return None
    return {
        "errors": [
            {
                "code": error.code,
                "message": error.message,
                "retryable": error.retryable,
                "context": dict(error.context),
            }
            for error in result.errors
        ]
    }
