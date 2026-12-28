"""Retention and cleanup planning for stored workspace data.

Cleanup is conservative by design: only terminal scans, assets/findings not seen
since the cutoff, report records older than the cutoff, and expired provider
cache rows are eligible. Audit records are never deleted by retention cleanup.
The caller owns the transaction and performs any report file removal after the
database rows are deleted.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from reconforge.core.time import to_iso


@dataclass(frozen=True, slots=True)
class CleanupPlan:
    """Counts and report paths selected by a cleanup preview or apply run."""

    workspace_id: str
    older_than_days: int
    cutoff: datetime
    dry_run: bool
    scans: int
    assets: int
    findings: int
    reports: int
    report_paths: tuple[str, ...]
    cache_entries: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace_id": self.workspace_id,
            "older_than_days": self.older_than_days,
            "cutoff": to_iso(self.cutoff),
            "dry_run": self.dry_run,
            "scans": self.scans,
            "assets": self.assets,
            "findings": self.findings,
            "reports": self.reports,
            "report_paths": list(self.report_paths),
            "cache_entries": self.cache_entries,
        }


def cleanup_workspace_database(
    connection: sqlite3.Connection,
    workspace_id: str,
    *,
    older_than_days: int,
    cutoff: datetime,
    now: datetime,
    dry_run: bool,
) -> CleanupPlan:
    """Preview or delete rows older than ``cutoff`` for one workspace."""

    cutoff_iso = to_iso(cutoff)
    now_iso = to_iso(now)

    report_rows = connection.execute(
        """
        SELECT path FROM reports
         WHERE workspace_id = ? AND created_at < ?
         ORDER BY created_at, id
        """,
        (workspace_id, cutoff_iso),
    ).fetchall()
    report_paths = tuple(str(row["path"]) for row in report_rows)

    if dry_run:
        scans = _count(
            connection,
            """
            SELECT COUNT(*) AS total FROM scans
             WHERE workspace_id = ?
               AND status IN ('completed', 'partial', 'failed', 'cancelled')
               AND COALESCE(finished_at, started_at) < ?
            """,
            (workspace_id, cutoff_iso),
        )
        assets = _count(
            connection,
            "SELECT COUNT(*) AS total FROM assets WHERE workspace_id = ? AND last_seen < ?",
            (workspace_id, cutoff_iso),
        )
        findings = _count(
            connection,
            "SELECT COUNT(*) AS total FROM findings WHERE workspace_id = ? AND last_seen < ?",
            (workspace_id, cutoff_iso),
        )
        cache_entries = _count(
            connection,
            "SELECT COUNT(*) AS total FROM cache WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now_iso,),
        )
        reports = len(report_paths)
    else:
        reports = _delete(
            connection,
            "DELETE FROM reports WHERE workspace_id = ? AND created_at < ?",
            (workspace_id, cutoff_iso),
        )
        scans = _delete(
            connection,
            """
            DELETE FROM scans
             WHERE workspace_id = ?
               AND status IN ('completed', 'partial', 'failed', 'cancelled')
               AND COALESCE(finished_at, started_at) < ?
            """,
            (workspace_id, cutoff_iso),
        )
        findings = _delete(
            connection,
            "DELETE FROM findings WHERE workspace_id = ? AND last_seen < ?",
            (workspace_id, cutoff_iso),
        )
        assets = _delete(
            connection,
            "DELETE FROM assets WHERE workspace_id = ? AND last_seen < ?",
            (workspace_id, cutoff_iso),
        )
        cache_entries = _delete(
            connection,
            "DELETE FROM cache WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now_iso,),
        )

    return CleanupPlan(
        workspace_id=workspace_id,
        older_than_days=older_than_days,
        cutoff=cutoff,
        dry_run=dry_run,
        scans=scans,
        assets=assets,
        findings=findings,
        reports=reports,
        report_paths=report_paths,
        cache_entries=cache_entries,
    )


def _count(connection: sqlite3.Connection, sql: str, parameters: tuple[Any, ...]) -> int:
    row = connection.execute(sql, parameters).fetchone()
    return int(row["total"]) if row is not None else 0


def _delete(connection: sqlite3.Connection, sql: str, parameters: tuple[Any, ...]) -> int:
    cursor = connection.execute(sql, parameters)
    return int(cursor.rowcount or 0)
