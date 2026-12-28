"""SQL helpers for the storage layer.

These functions take an open :class:`sqlite3.Connection` and never manage
transactions themselves. That keeps multi-table operations (for example,
persisting a module result) atomic under a single caller-owned transaction.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from reconforge.core.time import to_iso
from reconforge.models.assets import Asset
from reconforge.models.enums import ScanStatus
from reconforge.models.findings import Finding
from reconforge.storage.records import (
    AssetRecord,
    AuditRecord,
    FindingRecord,
    ModuleRunRecord,
    ReportRecord,
    ScanCheckpoint,
    ScanRecord,
    WorkspaceRecord,
    asset_from_row,
    audit_from_row,
    encode_json,
    finding_from_row,
    module_run_from_row,
    report_from_row,
    scan_from_row,
    workspace_from_row,
)

# ---------------------------------------------------------------------------
# Workspaces
# ---------------------------------------------------------------------------


def insert_workspace(connection: sqlite3.Connection, record: WorkspaceRecord) -> None:
    connection.execute(
        """
        INSERT INTO workspaces
            (id, name, slug, created_at, updated_at, scope_json, scope_digest,
             authorization_ref)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.id,
            record.name,
            record.slug,
            _iso(record.created_at),
            _iso(record.updated_at),
            encode_json(record.scope_json),
            record.scope_digest,
            record.authorization_ref,
        ),
    )


def get_workspace(connection: sqlite3.Connection, workspace_id: str) -> WorkspaceRecord | None:
    row = connection.execute("SELECT * FROM workspaces WHERE id = ?", (workspace_id,)).fetchone()
    return workspace_from_row(row) if row is not None else None


def get_workspace_by_slug(connection: sqlite3.Connection, slug: str) -> WorkspaceRecord | None:
    row = connection.execute("SELECT * FROM workspaces WHERE slug = ?", (slug,)).fetchone()
    return workspace_from_row(row) if row is not None else None


def list_workspaces(connection: sqlite3.Connection) -> tuple[WorkspaceRecord, ...]:
    rows = connection.execute("SELECT * FROM workspaces ORDER BY slug").fetchall()
    return tuple(workspace_from_row(row) for row in rows)


def update_workspace_scope(
    connection: sqlite3.Connection,
    workspace_id: str,
    *,
    scope: dict[str, Any],
    scope_digest: str,
    authorization_ref: str | None,
    updated_at: datetime,
) -> WorkspaceRecord | None:
    connection.execute(
        """
        UPDATE workspaces
           SET scope_json = ?, scope_digest = ?, authorization_ref = ?, updated_at = ?
         WHERE id = ?
        """,
        (
            encode_json(scope),
            scope_digest,
            authorization_ref,
            _iso(updated_at),
            workspace_id,
        ),
    )
    return get_workspace(connection, workspace_id)


def delete_workspace(connection: sqlite3.Connection, workspace_id: str) -> bool:
    cursor = connection.execute("DELETE FROM workspaces WHERE id = ?", (workspace_id,))
    return cursor.rowcount > 0


# ---------------------------------------------------------------------------
# Scans and module runs
# ---------------------------------------------------------------------------


def insert_scan(connection: sqlite3.Connection, record: ScanRecord) -> None:
    connection.execute(
        """
        INSERT INTO scans
            (id, workspace_id, command, profile, target, status, started_at,
             finished_at, checkpoint_json, profile_json, scope_json,
             options_json, scope_digest, authorization_ref, config_digest,
             tool_version, error_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.id,
            record.workspace_id,
            record.command,
            record.profile,
            record.target,
            record.status.value,
            _iso(record.started_at),
            _iso(record.finished_at) if record.finished_at else None,
            encode_json(record.checkpoint.to_dict()),
            encode_json(record.profile_json),
            encode_json(record.scope_json),
            encode_json(record.module_options),
            record.scope_digest,
            record.authorization_ref,
            record.config_digest,
            record.tool_version,
            encode_json(record.error) if record.error else None,
        ),
    )


def get_scan(connection: sqlite3.Connection, scan_id: str) -> ScanRecord | None:
    row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return scan_from_row(row) if row is not None else None


def list_scans(
    connection: sqlite3.Connection,
    workspace_id: str,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[ScanRecord, ...]:
    rows = connection.execute(
        """
        SELECT * FROM scans
         WHERE workspace_id = ?
         ORDER BY started_at DESC, id DESC
         LIMIT ? OFFSET ?
        """,
        (workspace_id, max(1, limit), max(0, offset)),
    ).fetchall()
    return tuple(scan_from_row(row) for row in rows)


def count_scans(connection: sqlite3.Connection, workspace_id: str) -> int:
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM scans WHERE workspace_id = ?", (workspace_id,)
    ).fetchone()
    return int(row["total"]) if row is not None else 0


def update_scan_status(
    connection: sqlite3.Connection,
    scan_id: str,
    status: ScanStatus,
    *,
    finished_at: datetime | None = None,
    error: dict[str, Any] | None = None,
) -> bool:
    cursor = connection.execute(
        """
        UPDATE scans
           SET status = ?, finished_at = ?, error_json = ?
         WHERE id = ?
        """,
        (
            status.value,
            _iso(finished_at) if finished_at else None,
            _encode_optional(error),
            scan_id,
        ),
    )
    return cursor.rowcount > 0


def reopen_scan(connection: sqlite3.Connection, scan_id: str) -> bool:
    cursor = connection.execute(
        """
        UPDATE scans
           SET status = ?, finished_at = NULL, error_json = NULL
         WHERE id = ?
        """,
        (ScanStatus.RUNNING.value, scan_id),
    )
    return cursor.rowcount > 0


def save_scan_checkpoint(
    connection: sqlite3.Connection, scan_id: str, checkpoint: ScanCheckpoint
) -> bool:
    cursor = connection.execute(
        "UPDATE scans SET checkpoint_json = ? WHERE id = ?",
        (encode_json(checkpoint.to_dict()), scan_id),
    )
    return cursor.rowcount > 0


def upsert_module_run(connection: sqlite3.Connection, record: ModuleRunRecord) -> None:
    connection.execute(
        """
        INSERT INTO module_runs
            (id, scan_id, module, category, status, started_at, finished_at,
             metrics_json, error_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(scan_id, module) DO UPDATE SET
            status = excluded.status,
            started_at = excluded.started_at,
            finished_at = excluded.finished_at,
            metrics_json = excluded.metrics_json,
            error_json = excluded.error_json
        """,
        (
            record.id,
            record.scan_id,
            record.module,
            record.category,
            record.status,
            _iso(record.started_at),
            _iso(record.finished_at) if record.finished_at else None,
            encode_json(record.metrics),
            _encode_optional(record.error),
        ),
    )


def list_module_runs(connection: sqlite3.Connection, scan_id: str) -> tuple[ModuleRunRecord, ...]:
    rows = connection.execute(
        "SELECT * FROM module_runs WHERE scan_id = ? ORDER BY started_at, module",
        (scan_id,),
    ).fetchall()
    return tuple(module_run_from_row(row) for row in rows)


# ---------------------------------------------------------------------------
# Assets and findings
# ---------------------------------------------------------------------------


def upsert_asset(
    connection: sqlite3.Connection,
    workspace_id: str,
    asset: Asset,
    *,
    seen_at: datetime,
    scan_id: str | None,
    module: str,
) -> int:
    row = connection.execute(
        """
        INSERT INTO assets
            (workspace_id, kind, value, normalized, in_scope, first_seen,
             last_seen, attributes_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(workspace_id, kind, normalized) DO UPDATE SET
            value = excluded.value,
            in_scope = excluded.in_scope,
            last_seen = excluded.last_seen,
            attributes_json = excluded.attributes_json
        RETURNING id
        """,
        (
            workspace_id,
            asset.kind.value,
            asset.value,
            asset.normalized,
            int(asset.in_scope),
            _iso(seen_at),
            _iso(seen_at),
            encode_json(dict(asset.attributes)),
        ),
    ).fetchone()
    if row is None:  # pragma: no cover - RETURNING always yields a row here
        raise sqlite3.DatabaseError("asset upsert returned no identifier")
    asset_id = int(row["id"])

    connection.execute(
        """
        INSERT OR IGNORE INTO asset_sources (asset_id, scan_id, module, first_seen)
        VALUES (?, ?, ?, ?)
        """,
        (asset_id, scan_id, module, _iso(seen_at)),
    )
    return asset_id


def find_asset_id(connection: sqlite3.Connection, workspace_id: str, key: str | None) -> int | None:
    if not key:
        return None
    row = connection.execute(
        """
        SELECT id FROM assets
         WHERE workspace_id = ? AND (normalized = ? OR value = ?)
         LIMIT 1
        """,
        (workspace_id, key, key),
    ).fetchone()
    return int(row["id"]) if row is not None else None


def upsert_finding(
    connection: sqlite3.Connection,
    workspace_id: str,
    finding: Finding,
    *,
    seen_at: datetime,
    scan_id: str | None,
    asset_id: int | None,
) -> int:
    row = connection.execute(
        """
        INSERT INTO findings
            (workspace_id, scan_id, asset_id, module, type, severity, confidence,
             title, description, asset_key, evidence_json, references_json,
             tags_json, dedupe_key, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(workspace_id, dedupe_key) DO UPDATE SET
            scan_id = excluded.scan_id,
            asset_id = excluded.asset_id,
            severity = excluded.severity,
            confidence = excluded.confidence,
            title = excluded.title,
            description = excluded.description,
            asset_key = excluded.asset_key,
            evidence_json = excluded.evidence_json,
            references_json = excluded.references_json,
            tags_json = excluded.tags_json,
            last_seen = excluded.last_seen
        RETURNING id
        """,
        (
            workspace_id,
            scan_id,
            asset_id,
            finding.module,
            finding.type,
            finding.severity.value,
            finding.confidence.value,
            finding.title,
            finding.description,
            finding.asset_key,
            encode_json(dict(finding.evidence)),
            encode_json(list(finding.references)),
            encode_json(list(finding.tags)),
            finding.dedupe_key,
            _iso(seen_at),
            _iso(seen_at),
        ),
    ).fetchone()
    if row is None:  # pragma: no cover - RETURNING always yields a row here
        raise sqlite3.DatabaseError("finding upsert returned no identifier")
    return int(row["id"])


def list_assets(
    connection: sqlite3.Connection,
    workspace_id: str,
    *,
    kind: str | None = None,
    limit: int = 500,
    offset: int = 0,
) -> tuple[AssetRecord, ...]:
    if kind is None:
        rows = connection.execute(
            """
            SELECT * FROM assets
             WHERE workspace_id = ?
             ORDER BY kind, normalized
             LIMIT ? OFFSET ?
            """,
            (workspace_id, max(1, limit), max(0, offset)),
        ).fetchall()
    else:
        rows = connection.execute(
            """
            SELECT * FROM assets
             WHERE workspace_id = ? AND kind = ?
             ORDER BY normalized
             LIMIT ? OFFSET ?
            """,
            (workspace_id, kind, max(1, limit), max(0, offset)),
        ).fetchall()
    return tuple(asset_from_row(row) for row in rows)


def list_assets_for_scan(
    connection: sqlite3.Connection,
    scan_id: str,
    *,
    limit: int = 500,
    offset: int = 0,
) -> tuple[AssetRecord, ...]:
    rows = connection.execute(
        """
        SELECT DISTINCT a.*
          FROM assets a
          JOIN asset_sources s ON s.asset_id = a.id
         WHERE s.scan_id = ?
         ORDER BY a.kind, a.normalized
         LIMIT ? OFFSET ?
        """,
        (scan_id, max(1, limit), max(0, offset)),
    ).fetchall()
    return tuple(asset_from_row(row) for row in rows)


def count_assets(connection: sqlite3.Connection, workspace_id: str) -> int:
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM assets WHERE workspace_id = ?", (workspace_id,)
    ).fetchone()
    return int(row["total"]) if row is not None else 0


def list_findings(
    connection: sqlite3.Connection,
    workspace_id: str,
    *,
    scan_id: str | None = None,
    limit: int = 500,
    offset: int = 0,
) -> tuple[FindingRecord, ...]:
    severity_order = """
        ORDER BY CASE severity
            WHEN 'critical' THEN 0
            WHEN 'high' THEN 1
            WHEN 'medium' THEN 2
            WHEN 'low' THEN 3
            WHEN 'info' THEN 4
            ELSE 5
        END, title, id
        LIMIT ? OFFSET ?
    """
    if scan_id is None:
        rows = connection.execute(
            f"SELECT * FROM findings WHERE workspace_id = ? {severity_order}",  # noqa: S608
            (workspace_id, max(1, limit), max(0, offset)),
        ).fetchall()
    else:
        rows = connection.execute(
            f"SELECT * FROM findings WHERE workspace_id = ? AND scan_id = ?"  # noqa: S608
            f" {severity_order}",
            (workspace_id, scan_id, max(1, limit), max(0, offset)),
        ).fetchall()
    return tuple(finding_from_row(row) for row in rows)


def count_findings(connection: sqlite3.Connection, workspace_id: str) -> int:
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM findings WHERE workspace_id = ?", (workspace_id,)
    ).fetchone()
    return int(row["total"]) if row is not None else 0


# ---------------------------------------------------------------------------
# Provider cache
# ---------------------------------------------------------------------------


def get_cache_payload(
    connection: sqlite3.Connection,
    provider: str,
    cache_key: str,
    *,
    now: datetime,
) -> str | None:
    row = connection.execute(
        """
        SELECT payload_json, expires_at
          FROM cache
         WHERE provider = ? AND cache_key = ?
        """,
        (provider, cache_key),
    ).fetchone()
    if row is None or row["payload_json"] is None:
        return None
    expires_at = row["expires_at"]
    if isinstance(expires_at, str) and expires_at <= _iso(now):
        return None
    return str(row["payload_json"])


def upsert_cache_payload(
    connection: sqlite3.Connection,
    provider: str,
    cache_key: str,
    *,
    payload_json: str,
    fetched_at: datetime,
    expires_at: datetime,
) -> None:
    connection.execute(
        """
        INSERT INTO cache
            (provider, cache_key, status_code, payload_json, fetched_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(provider, cache_key) DO UPDATE SET
            status_code = excluded.status_code,
            payload_json = excluded.payload_json,
            fetched_at = excluded.fetched_at,
            expires_at = excluded.expires_at
        """,
        (
            provider,
            cache_key,
            None,
            payload_json,
            _iso(fetched_at),
            _iso(expires_at),
        ),
    )


def delete_expired_cache(connection: sqlite3.Connection, *, now: datetime) -> int:
    cursor = connection.execute(
        "DELETE FROM cache WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (_iso(now),),
    )
    return int(cursor.rowcount or 0)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def insert_report(connection: sqlite3.Connection, record: ReportRecord) -> None:
    connection.execute(
        """
        INSERT INTO reports (id, workspace_id, scan_id, format, path, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            record.id,
            record.workspace_id,
            record.scan_id,
            record.format,
            record.path,
            _iso(record.created_at),
        ),
    )


def get_report(connection: sqlite3.Connection, report_id: str) -> ReportRecord | None:
    row = connection.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    return report_from_row(row) if row is not None else None


def list_reports(
    connection: sqlite3.Connection,
    workspace_id: str,
    *,
    limit: int = 100,
    offset: int = 0,
) -> tuple[ReportRecord, ...]:
    rows = connection.execute(
        """
        SELECT * FROM reports
         WHERE workspace_id = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ? OFFSET ?
        """,
        (workspace_id, max(1, limit), max(0, offset)),
    ).fetchall()
    return tuple(report_from_row(row) for row in rows)


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def insert_audit(connection: sqlite3.Connection, record: AuditRecord) -> int:
    cursor = connection.execute(
        """
        INSERT INTO audit_log
            (ts, workspace_id, scan_id, actor, action, target, decision, reason,
             detail_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _iso(record.ts),
            record.workspace_id,
            record.scan_id,
            record.actor,
            record.action,
            record.target,
            record.decision,
            record.reason,
            encode_json(dict(record.detail)),
        ),
    )
    return int(cursor.lastrowid or 0)


def list_audit(
    connection: sqlite3.Connection,
    *,
    scan_id: str | None = None,
    workspace_id: str | None = None,
    limit: int = 100,
) -> tuple[AuditRecord, ...]:
    clauses: list[str] = []
    parameters: list[Any] = []
    if scan_id is not None:
        clauses.append("scan_id = ?")
        parameters.append(scan_id)
    if workspace_id is not None:
        clauses.append("workspace_id = ?")
        parameters.append(workspace_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    parameters.append(max(1, limit))
    rows = connection.execute(
        f"SELECT * FROM audit_log {where} ORDER BY id DESC LIMIT ?",  # noqa: S608
        parameters,
    ).fetchall()
    return tuple(audit_from_row(row) for row in rows)


def _iso(value: datetime) -> str:
    return to_iso(value)


def _encode_optional(value: Mapping[str, Any] | None) -> str | None:
    return encode_json(value) if value else None
