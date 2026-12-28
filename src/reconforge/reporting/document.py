"""Immutable, schema-versioned report document model.

The document is the single contract between the builder and every renderer.
Renderers are pure functions over this object; JSON is the canonical
machine-readable form, and Markdown/HTML/CSV are views of the same data.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any

from reconforge.core.time import to_iso
from reconforge.reporting.redact import redact_report_text
from reconforge.storage.records import WorkspaceRecord

SCHEMA_VERSION = 1
REPORT_KIND = "reconforge.report"
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


def _freeze(value: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(value))


@dataclass(frozen=True, slots=True)
class WorkspaceSection:
    id: str
    name: str
    slug: str
    created_at: datetime
    updated_at: datetime
    authorization_ref: str | None
    scope_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "created_at": to_iso(self.created_at),
            "updated_at": to_iso(self.updated_at),
            "authorization_ref": self.authorization_ref,
            "scope_digest": self.scope_digest,
        }


def workspace_section(record: WorkspaceRecord) -> WorkspaceSection:
    """Build a redacted workspace section from a stored workspace record."""

    return WorkspaceSection(
        id=redact_report_text(record.id),
        name=redact_report_text(record.name),
        slug=redact_report_text(record.slug),
        created_at=record.created_at,
        updated_at=record.updated_at,
        authorization_ref=(
            redact_report_text(record.authorization_ref) if record.authorization_ref else None
        ),
        scope_digest=redact_report_text(record.scope_digest),
    )


@dataclass(frozen=True, slots=True)
class DomainRuleSection:
    domain: str
    include_subdomains: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "include_subdomains": self.include_subdomains,
        }


@dataclass(frozen=True, slots=True)
class AuthorizationSection:
    statement: str
    reference: str | None
    confirmed: bool
    scope_digest: str
    allow_domains: tuple[DomainRuleSection, ...]
    allow_ips: tuple[str, ...]
    allow_ports: tuple[str, ...] | None
    allow_schemes: tuple[str, ...]
    allow_methods: tuple[str, ...]
    deny_domains: tuple[DomainRuleSection, ...]
    deny_ips: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "statement": self.statement,
            "reference": self.reference,
            "confirmed": self.confirmed,
            "scope_digest": self.scope_digest,
            "allow": {
                "domains": [rule.to_dict() for rule in self.allow_domains],
                "ips": list(self.allow_ips),
                "ports": list(self.allow_ports) if self.allow_ports is not None else None,
                "schemes": list(self.allow_schemes),
                "methods": list(self.allow_methods),
            },
            "deny": {
                "domains": [rule.to_dict() for rule in self.deny_domains],
                "ips": list(self.deny_ips),
            },
        }


@dataclass(frozen=True, slots=True)
class ModuleRunSection:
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
            "module": self.module,
            "category": self.category,
            "status": self.status,
            "started_at": to_iso(self.started_at),
            "finished_at": to_iso(self.finished_at) if self.finished_at else None,
            "metrics": dict(self.metrics),
            "error": dict(self.error) if self.error else None,
        }


@dataclass(frozen=True, slots=True)
class ScanSection:
    id: str
    command: str
    profile: str
    target: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    scope_digest: str
    authorization_ref: str | None
    tool_version: str | None
    modules: tuple[ModuleRunSection, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "command": self.command,
            "profile": self.profile,
            "target": self.target,
            "status": self.status,
            "started_at": to_iso(self.started_at),
            "finished_at": to_iso(self.finished_at) if self.finished_at else None,
            "scope_digest": self.scope_digest,
            "authorization_ref": self.authorization_ref,
            "tool_version": self.tool_version,
            "modules": [module.to_dict() for module in self.modules],
        }


@dataclass(frozen=True, slots=True)
class MethodologyStep:
    title: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {"title": self.title, "description": self.description}


@dataclass(frozen=True, slots=True)
class AssetItem:
    kind: str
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
            "kind": self.kind,
            "value": self.value,
            "normalized": self.normalized,
            "in_scope": self.in_scope,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class AssetsSection:
    total: int
    truncated: bool
    counts_by_kind: Mapping[str, int]
    items: tuple[AssetItem, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "counts_by_kind", _freeze(self.counts_by_kind))

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "truncated": self.truncated,
            "counts_by_kind": dict(self.counts_by_kind),
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True, slots=True)
class FindingItem:
    severity: str
    confidence: str
    module: str
    type: str
    title: str
    description: str
    asset_key: str | None
    first_seen: datetime
    last_seen: datetime
    evidence: Mapping[str, Any] = field(default_factory=dict)
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence", _freeze(self.evidence))

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "confidence": self.confidence,
            "module": self.module,
            "type": self.type,
            "title": self.title,
            "description": self.description,
            "asset_key": self.asset_key,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "evidence": dict(self.evidence),
            "references": list(self.references),
            "tags": list(self.tags),
        }


@dataclass(frozen=True, slots=True)
class FindingsSection:
    total: int
    truncated: bool
    counts_by_severity: Mapping[str, int]
    items: tuple[FindingItem, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "counts_by_severity", _freeze(self.counts_by_severity))

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "truncated": self.truncated,
            "counts_by_severity": dict(self.counts_by_severity),
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True, slots=True)
class SummarySection:
    scans: int
    assets: int
    findings: int
    assets_by_kind: Mapping[str, int]
    findings_by_severity: Mapping[str, int]
    module_statuses: Mapping[str, int]

    def __post_init__(self) -> None:
        object.__setattr__(self, "assets_by_kind", _freeze(self.assets_by_kind))
        object.__setattr__(self, "findings_by_severity", _freeze(self.findings_by_severity))
        object.__setattr__(self, "module_statuses", _freeze(self.module_statuses))

    def to_dict(self) -> dict[str, Any]:
        return {
            "scans": self.scans,
            "assets": self.assets,
            "findings": self.findings,
            "assets_by_kind": dict(self.assets_by_kind),
            "findings_by_severity": dict(self.findings_by_severity),
            "module_statuses": dict(self.module_statuses),
        }


@dataclass(frozen=True, slots=True)
class LimitationsSection:
    items: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"items": list(self.items)}


@dataclass(frozen=True, slots=True)
class ToolVersion:
    name: str
    version: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "version": self.version}


@dataclass(frozen=True, slots=True)
class ToolVersionsSection:
    items: tuple[ToolVersion, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"items": [item.to_dict() for item in self.items]}


@dataclass(frozen=True, slots=True)
class AppendixSection:
    redaction_applied: bool
    max_assets: int
    max_findings: int
    truncated_assets: bool
    truncated_findings: bool
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "redaction_applied": self.redaction_applied,
            "max_assets": self.max_assets,
            "max_findings": self.max_findings,
            "truncated_assets": self.truncated_assets,
            "truncated_findings": self.truncated_findings,
            "notes": list(self.notes),
        }


@dataclass(frozen=True, slots=True)
class ReportDocument:
    schema_version: int
    generated_at: datetime
    workspace: WorkspaceSection
    authorization: AuthorizationSection
    scan: ScanSection | None
    methodology: tuple[MethodologyStep, ...]
    summary: SummarySection
    assets: AssetsSection
    findings: FindingsSection
    limitations: LimitationsSection
    tool_versions: ToolVersionsSection
    appendix: AppendixSection

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": REPORT_KIND,
            "generated_at": to_iso(self.generated_at),
            "workspace": self.workspace.to_dict(),
            "authorization": self.authorization.to_dict(),
            "scan": self.scan.to_dict() if self.scan else None,
            "methodology": [step.to_dict() for step in self.methodology],
            "summary": self.summary.to_dict(),
            "assets": self.assets.to_dict(),
            "findings": self.findings.to_dict(),
            "limitations": self.limitations.to_dict(),
            "tool_versions": self.tool_versions.to_dict(),
            "appendix": self.appendix.to_dict(),
        }
