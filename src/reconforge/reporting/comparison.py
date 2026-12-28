"""Deterministic scan comparison over stored assets and findings.

Asset deltas use exact per-scan ``asset_sources`` observations. Finding history
is not stored as a per-scan snapshot, so finding deltas are a documented
heuristic based on ``first_seen``/``last_seen`` interval overlap with each
scan's time window.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from reconforge.core.errors import ScanNotFound, ValidationError
from reconforge.core.time import to_iso
from reconforge.reporting.document import (
    SEVERITY_ORDER,
    WorkspaceSection,
    workspace_section,
)
from reconforge.reporting.markdown_report import escape_markdown_cell, escape_markdown_text
from reconforge.reporting.redact import redact_report_text
from reconforge.storage.records import AssetRecord, FindingRecord, ScanRecord, WorkspaceRecord
from reconforge.storage.storage import Storage

COMPARISON_SCHEMA_VERSION = 1
COMPARISON_KIND = "reconforge.comparison"


@dataclass(frozen=True, slots=True)
class ScanRef:
    id: str
    target: str
    profile: str
    command: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    scope_digest: str
    authorization_ref: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "profile": self.profile,
            "command": self.command,
            "status": self.status,
            "started_at": to_iso(self.started_at),
            "finished_at": to_iso(self.finished_at) if self.finished_at else None,
            "scope_digest": self.scope_digest,
            "authorization_ref": self.authorization_ref,
        }


@dataclass(frozen=True, slots=True)
class AssetComparisonItem:
    kind: str
    value: str
    normalized: str
    in_scope: bool
    first_seen: datetime
    last_seen: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "normalized": self.normalized,
            "in_scope": self.in_scope,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
        }


@dataclass(frozen=True, slots=True)
class FindingComparisonItem:
    key: str
    module: str
    type: str
    title: str
    description: str
    severity: str
    confidence: str
    asset_key: str | None
    first_seen: datetime
    last_seen: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "module": self.module,
            "type": self.type,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "asset_key": self.asset_key,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
        }


@dataclass(frozen=True, slots=True)
class AssetDelta:
    new: tuple[AssetComparisonItem, ...]
    resolved: tuple[AssetComparisonItem, ...]
    persistent: tuple[AssetComparisonItem, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "new": [item.to_dict() for item in self.new],
            "resolved": [item.to_dict() for item in self.resolved],
            "persistent": [item.to_dict() for item in self.persistent],
        }


@dataclass(frozen=True, slots=True)
class FindingDelta:
    new: tuple[FindingComparisonItem, ...]
    resolved: tuple[FindingComparisonItem, ...]
    persistent: tuple[FindingComparisonItem, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "new": [item.to_dict() for item in self.new],
            "resolved": [item.to_dict() for item in self.resolved],
            "persistent": [item.to_dict() for item in self.persistent],
        }


@dataclass(frozen=True, slots=True)
class ComparisonSummary:
    new_assets: int
    resolved_assets: int
    persistent_assets: int
    new_findings: int
    resolved_findings: int
    persistent_findings: int
    assets_truncated: bool
    findings_truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "assets": {
                "new": self.new_assets,
                "resolved": self.resolved_assets,
                "persistent": self.persistent_assets,
            },
            "findings": {
                "new": self.new_findings,
                "resolved": self.resolved_findings,
                "persistent": self.persistent_findings,
            },
            "truncated": {
                "assets": self.assets_truncated,
                "findings": self.findings_truncated,
            },
        }


@dataclass(frozen=True, slots=True)
class ComparisonDocument:
    schema_version: int
    workspace: WorkspaceSection
    baseline: ScanRef
    current: ScanRef
    summary: ComparisonSummary
    assets: AssetDelta
    findings: FindingDelta
    methodology: str
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": COMPARISON_KIND,
            "workspace": self.workspace.to_dict(),
            "baseline": self.baseline.to_dict(),
            "current": self.current.to_dict(),
            "summary": self.summary.to_dict(),
            "assets": self.assets.to_dict(),
            "findings": self.findings.to_dict(),
            "methodology": self.methodology,
            "limitations": list(self.limitations),
        }


class ScanComparator:
    """Read two scans and compute deterministic asset/finding deltas."""

    def __init__(self, storage: Storage, *, page_size: int = 500, max_items: int = 20_000) -> None:
        if page_size < 1:
            raise ValueError("page_size must be at least 1")
        if max_items < 1:
            raise ValueError("max_items must be at least 1")
        self._storage = storage
        self._page_size = page_size
        self._max_items = max_items

    async def compare(
        self,
        workspace: WorkspaceRecord,
        *,
        baseline_id: str,
        current_id: str,
    ) -> ComparisonDocument:
        """Compare ``baseline_id`` against ``current_id`` in ``workspace``."""

        if baseline_id == current_id:
            raise ValidationError("baseline and current scans must differ")
        baseline = await self._require_scan(baseline_id, workspace)
        current = await self._require_scan(current_id, workspace)
        if baseline.started_at > current.started_at:
            raise ValidationError(
                "baseline scan starts after current scan",
                detail="pass an older scan as --baseline and a newer scan as --current",
            )

        baseline_assets, baseline_truncated = await self._assets_for_scan(baseline.id)
        current_assets, current_truncated = await self._assets_for_scan(current.id)
        baseline_map = {
            (record.kind.value, record.normalized): record for record in baseline_assets
        }
        current_map = {(record.kind.value, record.normalized): record for record in current_assets}

        asset_delta = AssetDelta(
            new=_asset_items(current_map, sorted(current_map.keys() - baseline_map.keys())),
            resolved=_asset_items(baseline_map, sorted(baseline_map.keys() - current_map.keys())),
            persistent=_asset_items(current_map, sorted(current_map.keys() & baseline_map.keys())),
        )

        findings_records, findings_truncated = await self._findings_for_workspace(workspace.id)
        new_findings: list[FindingRecord] = []
        resolved_findings: list[FindingRecord] = []
        persistent_findings: list[FindingRecord] = []
        for record in findings_records:
            in_baseline = _overlaps(
                record.first_seen,
                record.last_seen,
                baseline.started_at,
                baseline.finished_at,
            )
            in_current = _overlaps(
                record.first_seen,
                record.last_seen,
                current.started_at,
                current.finished_at,
            )
            if in_baseline and in_current:
                persistent_findings.append(record)
            elif in_current:
                new_findings.append(record)
            elif in_baseline:
                resolved_findings.append(record)

        finding_delta = FindingDelta(
            new=_finding_items(new_findings),
            resolved=_finding_items(resolved_findings),
            persistent=_finding_items(persistent_findings),
        )

        assets_truncated = baseline_truncated or current_truncated
        limitations = [
            (
                "Finding history is inferred from first_seen/last_seen timestamps; findings are "
                "not stored as a per-scan snapshot."
            ),
            (
                "Results are limited to scans that persisted module data; interrupted scans "
                "reflect only the modules that finished."
            ),
        ]
        if assets_truncated:
            limitations.append(f"Asset comparison was capped at {self._max_items} assets per scan.")
        if findings_truncated:
            limitations.append(
                f"Finding comparison was capped at {self._max_items} stored findings."
            )

        return ComparisonDocument(
            schema_version=COMPARISON_SCHEMA_VERSION,
            workspace=workspace_section(workspace),
            baseline=_scan_ref(baseline),
            current=_scan_ref(current),
            summary=ComparisonSummary(
                new_assets=len(asset_delta.new),
                resolved_assets=len(asset_delta.resolved),
                persistent_assets=len(asset_delta.persistent),
                new_findings=len(finding_delta.new),
                resolved_findings=len(finding_delta.resolved),
                persistent_findings=len(finding_delta.persistent),
                assets_truncated=assets_truncated,
                findings_truncated=findings_truncated,
            ),
            assets=asset_delta,
            findings=finding_delta,
            methodology=redact_report_text(
                "Asset deltas use exact per-scan asset source observations. Finding deltas are "
                "a heuristic based on first_seen/last_seen interval overlap with each scan's "
                "time window."
            ),
            limitations=tuple(redact_report_text(item) for item in limitations),
        )

    async def _require_scan(self, scan_id: str, workspace: WorkspaceRecord) -> ScanRecord:
        scan = await self._storage.get_scan(scan_id)
        if scan is None:
            raise ScanNotFound(f"scan not found: {scan_id}")
        if scan.workspace_id != workspace.id:
            raise ValidationError(f"scan {scan_id} belongs to a different workspace")
        return scan

    async def _assets_for_scan(self, scan_id: str) -> tuple[list[AssetRecord], bool]:
        records: list[AssetRecord] = []
        offset = 0
        while len(records) < self._max_items:
            remaining = self._max_items - len(records)
            limit = min(self._page_size, remaining)
            page = await self._storage.list_assets_for_scan(scan_id, limit=limit, offset=offset)
            if not page:
                break
            records.extend(page)
            offset += len(page)
            if len(page) < limit:
                break
        truncated = False
        if len(records) >= self._max_items:
            probe = await self._storage.list_assets_for_scan(
                scan_id, limit=1, offset=self._max_items
            )
            truncated = bool(probe)
        return records, truncated

    async def _findings_for_workspace(self, workspace_id: str) -> tuple[list[FindingRecord], bool]:
        total = await self._storage.count_findings(workspace_id)
        records: list[FindingRecord] = []
        offset = 0
        while len(records) < self._max_items:
            remaining = self._max_items - len(records)
            limit = min(self._page_size, remaining)
            page = await self._storage.list_findings(workspace_id, limit=limit, offset=offset)
            if not page:
                break
            records.extend(page)
            offset += len(page)
            if len(page) < limit:
                break
        return records, total > len(records)


def _overlaps(
    first_seen: datetime, last_seen: datetime, start: datetime, end: datetime | None
) -> bool:
    if end is None:
        return last_seen >= start
    return first_seen <= end and last_seen >= start


def _scan_ref(scan: ScanRecord) -> ScanRef:
    return ScanRef(
        id=redact_report_text(scan.id),
        target=redact_report_text(scan.target),
        profile=redact_report_text(scan.profile),
        command=redact_report_text(scan.command),
        status=redact_report_text(scan.status.value),
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        scope_digest=redact_report_text(scan.scope_digest),
        authorization_ref=(
            redact_report_text(scan.authorization_ref) if scan.authorization_ref else None
        ),
    )


def _asset_items(
    records: dict[tuple[str, str], AssetRecord], keys: Sequence[tuple[str, str]]
) -> tuple[AssetComparisonItem, ...]:
    items: list[AssetComparisonItem] = []
    for key in keys:
        record = records[key]
        items.append(
            AssetComparisonItem(
                kind=record.kind.value,
                value=redact_report_text(record.value),
                normalized=redact_report_text(record.normalized),
                in_scope=record.in_scope,
                first_seen=record.first_seen,
                last_seen=record.last_seen,
            )
        )
    return tuple(items)


def _finding_sort_key(item: FindingComparisonItem) -> tuple[int, str, str, str]:
    rank = (
        SEVERITY_ORDER.index(item.severity)
        if item.severity in SEVERITY_ORDER
        else len(SEVERITY_ORDER)
    )
    return (rank, item.title.casefold(), item.title, item.key)


def _finding_items(records: Sequence[FindingRecord]) -> tuple[FindingComparisonItem, ...]:
    items = [
        FindingComparisonItem(
            key=redact_report_text(record.finding.dedupe_key),
            module=redact_report_text(record.finding.module),
            type=redact_report_text(record.finding.type),
            title=redact_report_text(record.finding.title),
            description=redact_report_text(record.finding.description),
            severity=record.finding.severity.value,
            confidence=record.finding.confidence.value,
            asset_key=(
                redact_report_text(record.finding.asset_key)
                if record.finding.asset_key is not None
                else None
            ),
            first_seen=record.first_seen,
            last_seen=record.last_seen,
        )
        for record in records
    ]
    items.sort(key=_finding_sort_key)
    return tuple(items)


def render_comparison_json(document: ComparisonDocument) -> str:
    """Render deterministic machine-readable comparison JSON."""

    return json.dumps(document.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_comparison_markdown(document: ComparisonDocument) -> str:
    """Render a deterministic Markdown view of a scan comparison."""

    data = document.to_dict()
    summary = document.summary
    lines: list[str] = [
        f"# ReconForge Scan Comparison: {escape_markdown_text(document.workspace.name)}",
        "",
    ]
    lines.extend(
        _table(
            ("Field", "Value"),
            [
                ("Schema version", escape_markdown_cell(str(data["schema_version"]))),
                ("Kind", escape_markdown_cell(str(data["kind"]))),
                ("Workspace", escape_markdown_cell(document.workspace.slug)),
            ],
        )
    )
    lines.append("")

    lines.append("## Scans")
    lines.append("")
    lines.extend(
        _table(
            ("Field", "Baseline", "Current"),
            [
                (
                    "ID",
                    escape_markdown_cell(document.baseline.id),
                    escape_markdown_cell(document.current.id),
                ),
                (
                    "Target",
                    escape_markdown_cell(document.baseline.target),
                    escape_markdown_cell(document.current.target),
                ),
                (
                    "Profile",
                    escape_markdown_cell(document.baseline.profile),
                    escape_markdown_cell(document.current.profile),
                ),
                (
                    "Status",
                    escape_markdown_cell(document.baseline.status),
                    escape_markdown_cell(document.current.status),
                ),
                (
                    "Started",
                    escape_markdown_cell(to_iso(document.baseline.started_at)),
                    escape_markdown_cell(to_iso(document.current.started_at)),
                ),
                (
                    "Finished",
                    escape_markdown_cell(
                        to_iso(document.baseline.finished_at)
                        if document.baseline.finished_at
                        else "-"
                    ),
                    escape_markdown_cell(
                        to_iso(document.current.finished_at)
                        if document.current.finished_at
                        else "-"
                    ),
                ),
            ],
        )
    )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.extend(
        _table(
            ("Category", "New", "Resolved", "Persistent"),
            [
                (
                    "Assets",
                    str(summary.new_assets),
                    str(summary.resolved_assets),
                    str(summary.persistent_assets),
                ),
                (
                    "Findings",
                    str(summary.new_findings),
                    str(summary.resolved_findings),
                    str(summary.persistent_findings),
                ),
            ],
        )
    )
    lines.append("")
    if summary.assets_truncated or summary.findings_truncated:
        lines.append(
            "Truncated: assets "
            f"{'yes' if summary.assets_truncated else 'no'}, findings "
            f"{'yes' if summary.findings_truncated else 'no'}"
        )
        lines.append("")

    lines.extend(_asset_section("New Assets", document.assets.new))
    lines.extend(_asset_section("Resolved Assets", document.assets.resolved))
    lines.extend(_asset_section("Persistent Assets", document.assets.persistent))
    lines.extend(_finding_section("New Findings", document.findings.new))
    lines.extend(_finding_section("Resolved Findings", document.findings.resolved))
    lines.extend(_finding_section("Persistent Findings", document.findings.persistent))

    lines.append("## Methodology")
    lines.append("")
    lines.append(escape_markdown_text(document.methodology))
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    for item in document.limitations:
        lines.append(f"- {escape_markdown_text(item)}")
    lines.append("")
    return "\n".join(lines)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _asset_section(title: str, items: Sequence[AssetComparisonItem]) -> list[str]:
    lines = [f"## {title} ({len(items)})", ""]
    if not items:
        lines.extend(["None.", ""])
        return lines
    lines.extend(
        _table(
            ("Kind", "Value", "In scope", "First seen", "Last seen"),
            [
                (
                    escape_markdown_cell(item.kind),
                    escape_markdown_cell(item.value),
                    "yes" if item.in_scope else "no",
                    escape_markdown_cell(to_iso(item.first_seen)),
                    escape_markdown_cell(to_iso(item.last_seen)),
                )
                for item in items
            ],
        )
    )
    lines.append("")
    return lines


def _finding_section(title: str, items: Sequence[FindingComparisonItem]) -> list[str]:
    lines = [f"## {title} ({len(items)})", ""]
    if not items:
        lines.extend(["None.", ""])
        return lines
    lines.extend(
        _table(
            ("Severity", "Confidence", "Title", "Module", "Type", "Asset"),
            [
                (
                    escape_markdown_cell(item.severity),
                    escape_markdown_cell(item.confidence),
                    escape_markdown_cell(item.title),
                    escape_markdown_cell(item.module),
                    escape_markdown_cell(item.type),
                    escape_markdown_cell(item.asset_key or "-"),
                )
                for item in items
            ],
        )
    )
    lines.append("")
    return lines
