"""Typed records returned by the storage layer.

The database stores primitives; these dataclasses are the contract used by the
rest of the application. Keeping conversion in one place means callers never
have to remember whether ``in_scope`` is an integer or a timestamp is a string.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any

from reconforge.core.time import from_iso, to_iso
from reconforge.models.enums import AssetKind, Confidence, ScanStatus, Severity
from reconforge.models.findings import Finding


def _freeze(value: Mapping[str, Any] | None) -> Mapping[str, Any]:
    return MappingProxyType(dict(value or {}))


def _decode_json(raw: str | None, default: Any) -> Any:
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True, slots=True)
class WorkspaceRecord:
    id: str
    name: str
    slug: str
    created_at: datetime
    updated_at: datetime
    scope_json: Mapping[str, Any]
    scope_digest: str
    authorization_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "created_at": to_iso(self.created_at),
            "updated_at": to_iso(self.updated_at),
            "scope_digest": self.scope_digest,
            "authorization_ref": self.authorization_ref,
        }


@dataclass(frozen=True, slots=True)
class ScanCheckpoint:
    """Enough state to resume a scan without replaying completed modules."""

    completed: tuple[str, ...] = ()
    assets: int = 0
    findings: int = 0
    version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "completed": list(self.completed),
            "assets": self.assets,
            "findings": self.findings,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> ScanCheckpoint:
        data = value or {}
        completed = data.get("completed", [])
        if not isinstance(completed, list | tuple):
            completed = []
        return cls(
            completed=tuple(str(item) for item in completed),
            assets=int(data.get("assets", 0) or 0),
            findings=int(data.get("findings", 0) or 0),
            version=int(data.get("version", 1) or 1),
        )


@dataclass(frozen=True, slots=True)
class ScanRecord:
    id: str
    workspace_id: str
    command: str
    profile: str
    target: str
    status: ScanStatus
    started_at: datetime
    finished_at: datetime | None = None
    checkpoint: ScanCheckpoint = field(default_factory=ScanCheckpoint)
    profile_json: Mapping[str, Any] = field(default_factory=dict)
    scope_json: Mapping[str, Any] = field(default_factory=dict)
    module_options: Mapping[str, Any] = field(default_factory=dict)
    scope_digest: str = ""
    authorization_ref: str | None = None
    config_digest: str | None = None
    tool_version: str | None = None
    error: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "profile_json", _freeze(self.profile_json))
        object.__setattr__(self, "scope_json", _freeze(self.scope_json))
        object.__setattr__(self, "module_options", _freeze(self.module_options))
        object.__setattr__(self, "error", _freeze(self.error) if self.error else None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "workspace_id": self.workspace_id,
            "command": self.command,
            "profile": self.profile,
            "target": self.target,
            "status": self.status.value,
            "started_at": to_iso(self.started_at),
            "finished_at": to_iso(self.finished_at) if self.finished_at else None,
            "checkpoint": self.checkpoint.to_dict(),
            "scope_digest": self.scope_digest,
            "authorization_ref": self.authorization_ref,
            "error": dict(self.error) if self.error else None,
        }


@dataclass(frozen=True, slots=True)
class ModuleRunRecord:
    id: str
    scan_id: str
    module: str
    category: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    metrics: Mapping[str, Any] = field(default_factory=dict)
    error: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "metrics", _freeze(self.metrics))
        object.__setattr__(self, "error", _freeze(self.error) if self.error else None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "module": self.module,
            "category": self.category,
            "status": self.status,
            "started_at": to_iso(self.started_at),
            "finished_at": to_iso(self.finished_at) if self.finished_at else None,
            "metrics": dict(self.metrics),
            "error": dict(self.error) if self.error else None,
        }


@dataclass(frozen=True, slots=True)
class AssetRecord:
    id: int
    workspace_id: str
    kind: AssetKind
    value: str
    normalized: str
    in_scope: bool
    first_seen: datetime
    last_seen: datetime
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", _freeze(self.attributes))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "workspace_id": self.workspace_id,
            "kind": self.kind.value,
            "value": self.value,
            "normalized": self.normalized,
            "in_scope": self.in_scope,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class FindingRecord:
    id: int
    workspace_id: str
    scan_id: str | None
    asset_id: int | None
    finding: Finding
    first_seen: datetime
    last_seen: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "workspace_id": self.workspace_id,
            "scan_id": self.scan_id,
            "asset_id": self.asset_id,
            "module": self.finding.module,
            "type": self.finding.type,
            "title": self.finding.title,
            "description": self.finding.description,
            "severity": self.finding.severity.value,
            "confidence": self.finding.confidence.value,
            "asset_key": self.finding.asset_key,
            "evidence": dict(self.finding.evidence),
            "references": list(self.finding.references),
            "tags": list(self.finding.tags),
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
        }


@dataclass(frozen=True, slots=True)
class ReportRecord:
    """Metadata for one generated report or comparison file."""

    id: str
    workspace_id: str | None
    scan_id: str | None
    format: str
    path: str
    created_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "workspace_id": self.workspace_id,
            "scan_id": self.scan_id,
            "format": self.format,
            "path": self.path,
            "created_at": to_iso(self.created_at),
        }


@dataclass(frozen=True, slots=True)
class AuditRecord:
    ts: datetime
    action: str
    workspace_id: str | None = None
    scan_id: str | None = None
    actor: str | None = None
    target: str | None = None
    decision: str | None = None
    reason: str | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)
    id: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "detail", _freeze(self.detail))

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ts": to_iso(self.ts),
            "action": self.action,
            "workspace_id": self.workspace_id,
            "scan_id": self.scan_id,
            "actor": self.actor,
            "target": self.target,
            "decision": self.decision,
            "reason": self.reason,
            "detail": dict(self.detail),
        }
        if self.id is not None:
            payload["id"] = self.id
        return payload


@dataclass(frozen=True, slots=True)
class PersistedCounts:
    assets: int = 0
    findings: int = 0


def workspace_from_row(row: Any) -> WorkspaceRecord:
    return WorkspaceRecord(
        id=row["id"],
        name=row["name"],
        slug=row["slug"],
        created_at=from_iso(row["created_at"]),
        updated_at=from_iso(row["updated_at"]),
        scope_json=_decode_json(row["scope_json"], {}),
        scope_digest=row["scope_digest"],
        authorization_ref=row["authorization_ref"],
    )


def scan_from_row(row: Any) -> ScanRecord:
    return ScanRecord(
        id=row["id"],
        workspace_id=row["workspace_id"],
        command=row["command"],
        profile=row["profile"],
        target=row["target"],
        status=ScanStatus(row["status"]),
        started_at=from_iso(row["started_at"]),
        finished_at=from_iso(row["finished_at"]) if row["finished_at"] else None,
        checkpoint=ScanCheckpoint.from_mapping(_decode_json(row["checkpoint_json"], {})),
        profile_json=_decode_json(row["profile_json"], {}),
        scope_json=_decode_json(row["scope_json"], {}),
        module_options=_decode_json(row["options_json"], {}),
        scope_digest=row["scope_digest"],
        authorization_ref=row["authorization_ref"],
        config_digest=row["config_digest"],
        tool_version=row["tool_version"],
        error=_decode_json(row["error_json"], None),
    )


def module_run_from_row(row: Any) -> ModuleRunRecord:
    return ModuleRunRecord(
        id=row["id"],
        scan_id=row["scan_id"],
        module=row["module"],
        category=row["category"],
        status=row["status"],
        started_at=from_iso(row["started_at"]),
        finished_at=from_iso(row["finished_at"]) if row["finished_at"] else None,
        metrics=_decode_json(row["metrics_json"], {}),
        error=_decode_json(row["error_json"], None),
    )


def asset_from_row(row: Any) -> AssetRecord:
    return AssetRecord(
        id=row["id"],
        workspace_id=row["workspace_id"],
        kind=AssetKind(row["kind"]),
        value=row["value"],
        normalized=row["normalized"],
        in_scope=bool(row["in_scope"]),
        first_seen=from_iso(row["first_seen"]),
        last_seen=from_iso(row["last_seen"]),
        attributes=_decode_json(row["attributes_json"], {}),
    )


def finding_from_row(row: Any) -> FindingRecord:
    finding = Finding(
        module=row["module"],
        type=row["type"],
        title=row["title"],
        description=row["description"],
        severity=Severity(row["severity"]),
        confidence=Confidence(row["confidence"]),
        asset_key=row["asset_key"],
        evidence=_decode_json(row["evidence_json"], {}),
        references=tuple(_decode_json(row["references_json"], [])),
        tags=tuple(_decode_json(row["tags_json"], [])),
    )
    return FindingRecord(
        id=row["id"],
        workspace_id=row["workspace_id"],
        scan_id=row["scan_id"],
        asset_id=row["asset_id"],
        finding=finding,
        first_seen=from_iso(row["first_seen"]),
        last_seen=from_iso(row["last_seen"]),
    )


def report_from_row(row: Any) -> ReportRecord:
    return ReportRecord(
        id=row["id"],
        workspace_id=row["workspace_id"],
        scan_id=row["scan_id"],
        format=row["format"],
        path=row["path"],
        created_at=from_iso(row["created_at"]),
    )


def audit_from_row(row: Any) -> AuditRecord:
    return AuditRecord(
        id=row["id"],
        ts=from_iso(row["ts"]),
        workspace_id=row["workspace_id"],
        scan_id=row["scan_id"],
        actor=row["actor"],
        action=row["action"],
        target=row["target"],
        decision=row["decision"],
        reason=row["reason"],
        detail=_decode_json(row["detail_json"], {}),
    )


def encode_json(value: Any) -> str:
    """Stable JSON encoding for JSON columns and audit lines.

    Dataclasses freeze their mappings with ``MappingProxyType``; plain
    ``json.dumps`` rejects that type, so mappings and sequences are converted to
    ordinary containers first.
    """

    return json.dumps(_plain(value), sort_keys=True, default=str, separators=(",", ":"))


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return value
