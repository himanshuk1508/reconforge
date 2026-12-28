"""Build an immutable, redacted report document from stored workspace data.

The builder only reads through the async :class:`Storage` facade: reporting never
opens SQLite connections directly and never mutates scan state. Large
workspaces are read in pages and capped by ``max_assets``/``max_findings`` so
rendering stays bounded.
"""

from __future__ import annotations

import platform
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any, cast

from reconforge import __version__
from reconforge.core.errors import ScanNotFound
from reconforge.core.time import utc_now
from reconforge.models.enums import ScanStatus
from reconforge.reporting.document import (
    SCHEMA_VERSION,
    SEVERITY_ORDER,
    AppendixSection,
    AssetItem,
    AssetsSection,
    AuthorizationSection,
    DomainRuleSection,
    FindingItem,
    FindingsSection,
    LimitationsSection,
    MethodologyStep,
    ModuleRunSection,
    ReportDocument,
    ScanSection,
    SummarySection,
    ToolVersion,
    ToolVersionsSection,
    workspace_section,
)
from reconforge.reporting.redact import redact_report_text, redact_value
from reconforge.scope.models import DomainRule, ScopeSpec
from reconforge.storage.records import (
    AssetRecord,
    FindingRecord,
    ModuleRunRecord,
    ScanRecord,
    WorkspaceRecord,
)
from reconforge.storage.storage import Storage

AUTHORIZATION_STATEMENT = (
    "This report documents reconnaissance performed only within the scope recorded below "
    "and the workspace scope digest. Findings describe observations and potential issues; "
    "they are not proof of exploitability."
)

_APPENDIX_NOTES = (
    "All dynamic text, mapping values, and URL query parameters pass through the report "
    "redaction pass before rendering.",
    "CSV exports prefix formula-leading cells; HTML reports autoescape dynamic values and load "
    "no remote assets.",
    "An asset is an observable entity; a finding is an observation or interpretation about an "
    "asset.",
)


def _redacted_mapping(value: Mapping[str, Any]) -> dict[str, Any]:
    result = redact_value(dict(value))
    return cast(dict[str, Any], result)


def _domain_rules(rules: Sequence[DomainRule]) -> tuple[DomainRuleSection, ...]:
    return tuple(
        DomainRuleSection(
            domain=redact_report_text(rule.domain),
            include_subdomains=rule.include_subdomains,
        )
        for rule in rules
    )


class ReportBuilder:
    """Read workspace data and assemble a redacted :class:`ReportDocument`."""

    def __init__(
        self,
        storage: Storage,
        *,
        page_size: int = 500,
        max_assets: int = 10_000,
        max_findings: int = 5_000,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if page_size < 1:
            raise ValueError("page_size must be at least 1")
        if max_assets < 1:
            raise ValueError("max_assets must be at least 1")
        if max_findings < 1:
            raise ValueError("max_findings must be at least 1")
        self._storage = storage
        self._page_size = page_size
        self._max_assets = max_assets
        self._max_findings = max_findings
        self._clock = clock

    async def build(
        self,
        workspace: WorkspaceRecord,
        scope: ScopeSpec,
        *,
        scan_id: str | None = None,
        generated_at: datetime | None = None,
        tool_versions: Mapping[str, str] | None = None,
    ) -> ReportDocument:
        """Build a report for ``workspace`` using the latest or requested scan."""

        generated = generated_at or self._clock()
        if generated.tzinfo is None:
            raise ValueError("generated_at must be timezone-aware")

        scan = await self._resolve_scan(workspace, scan_id)
        modules = await self._load_modules(scan)
        assets, total_assets, truncated_assets = await self._load_assets(workspace.id)
        findings, total_findings, truncated_findings = await self._load_findings(workspace.id)
        scan_count = await self._storage.count_scans(workspace.id)

        asset_items = tuple(_asset_item(record) for record in assets)
        finding_items = tuple(_finding_item(record) for record in findings)
        severity_counts = _severity_counts(finding_items)
        kind_counts = dict(sorted(Counter(item.kind for item in asset_items).items()))

        scan_section = _scan_section(scan, modules) if scan is not None else None
        module_statuses = dict(sorted(Counter(module.status for module in modules).items()))
        limitations = _limitations(
            scan=scan,
            total_assets=total_assets,
            total_findings=total_findings,
            truncated_assets=truncated_assets,
            truncated_findings=truncated_findings,
            max_assets=self._max_assets,
            max_findings=self._max_findings,
        )

        return ReportDocument(
            schema_version=SCHEMA_VERSION,
            generated_at=generated,
            workspace=workspace_section(workspace),
            authorization=_authorization_section(scope, workspace),
            scan=scan_section,
            methodology=_methodology(scan),
            summary=SummarySection(
                scans=scan_count,
                assets=total_assets,
                findings=total_findings,
                assets_by_kind=kind_counts,
                findings_by_severity=severity_counts,
                module_statuses=module_statuses,
            ),
            assets=AssetsSection(
                total=total_assets,
                truncated=truncated_assets,
                counts_by_kind=kind_counts,
                items=asset_items,
            ),
            findings=FindingsSection(
                total=total_findings,
                truncated=truncated_findings,
                counts_by_severity=severity_counts,
                items=finding_items,
            ),
            limitations=LimitationsSection(items=limitations),
            tool_versions=_tool_versions(scan, tool_versions),
            appendix=AppendixSection(
                redaction_applied=True,
                max_assets=self._max_assets,
                max_findings=self._max_findings,
                truncated_assets=truncated_assets,
                truncated_findings=truncated_findings,
                notes=tuple(redact_report_text(note) for note in _APPENDIX_NOTES),
            ),
        )

    async def _resolve_scan(
        self, workspace: WorkspaceRecord, scan_id: str | None
    ) -> ScanRecord | None:
        if scan_id is not None:
            scan = await self._storage.get_scan(scan_id)
            if scan is None or scan.workspace_id != workspace.id:
                raise ScanNotFound(f"scan not found in workspace {workspace.slug}: {scan_id}")
            return scan
        scans = await self._storage.list_scans(workspace.id, limit=1)
        return scans[0] if scans else None

    async def _load_modules(self, scan: ScanRecord | None) -> tuple[ModuleRunRecord, ...]:
        if scan is None:
            return ()
        return await self._storage.list_module_runs(scan.id)

    async def _load_assets(self, workspace_id: str) -> tuple[list[AssetRecord], int, bool]:
        total = await self._storage.count_assets(workspace_id)
        records: list[AssetRecord] = []
        offset = 0
        while len(records) < self._max_assets:
            remaining = self._max_assets - len(records)
            limit = min(self._page_size, remaining)
            page = await self._storage.list_assets(workspace_id, limit=limit, offset=offset)
            if not page:
                break
            records.extend(page)
            offset += len(page)
            if len(page) < limit:
                break
        return records, total, total > len(records)

    async def _load_findings(self, workspace_id: str) -> tuple[list[FindingRecord], int, bool]:
        total = await self._storage.count_findings(workspace_id)
        records: list[FindingRecord] = []
        offset = 0
        while len(records) < self._max_findings:
            remaining = self._max_findings - len(records)
            limit = min(self._page_size, remaining)
            page = await self._storage.list_findings(workspace_id, limit=limit, offset=offset)
            if not page:
                break
            records.extend(page)
            offset += len(page)
            if len(page) < limit:
                break
        records.sort(key=_finding_sort_key)
        return records, total, total > len(records)


def _finding_sort_key(record: FindingRecord) -> tuple[int, str, str, int]:
    severity = record.finding.severity.value
    rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (rank, record.finding.title.casefold(), record.finding.title, record.id)


def _severity_counts(items: Sequence[FindingItem]) -> dict[str, int]:
    counts = Counter(item.severity for item in items)
    return {severity: counts[severity] for severity in SEVERITY_ORDER if counts[severity]}


def _asset_item(record: AssetRecord) -> AssetItem:
    return AssetItem(
        kind=record.kind.value,
        value=redact_report_text(record.value),
        normalized=redact_report_text(record.normalized),
        in_scope=record.in_scope,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        attributes=_redacted_mapping(record.attributes),
    )


def _finding_item(record: FindingRecord) -> FindingItem:
    finding = record.finding
    return FindingItem(
        severity=finding.severity.value,
        confidence=finding.confidence.value,
        module=redact_report_text(finding.module),
        type=redact_report_text(finding.type),
        title=redact_report_text(finding.title),
        description=redact_report_text(finding.description),
        asset_key=(
            redact_report_text(finding.asset_key) if finding.asset_key is not None else None
        ),
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        evidence=_redacted_mapping(finding.evidence),
        references=tuple(redact_report_text(value) for value in finding.references),
        tags=tuple(redact_report_text(value) for value in finding.tags),
    )


def _module_section(run: ModuleRunRecord) -> ModuleRunSection:
    return ModuleRunSection(
        module=redact_report_text(run.module),
        category=redact_report_text(run.category),
        status=redact_report_text(run.status),
        started_at=run.started_at,
        finished_at=run.finished_at,
        metrics=_redacted_mapping(run.metrics),
        error=_redacted_mapping(run.error) if run.error else None,
    )


def _scan_section(scan: ScanRecord, modules: Sequence[ModuleRunRecord]) -> ScanSection:
    return ScanSection(
        id=redact_report_text(scan.id),
        command=redact_report_text(scan.command),
        profile=redact_report_text(scan.profile),
        target=redact_report_text(scan.target),
        status=redact_report_text(scan.status.value),
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        scope_digest=redact_report_text(scan.scope_digest),
        authorization_ref=(
            redact_report_text(scan.authorization_ref) if scan.authorization_ref else None
        ),
        tool_version=(redact_report_text(scan.tool_version) if scan.tool_version else None),
        modules=tuple(_module_section(run) for run in modules),
    )


def _authorization_section(scope: ScopeSpec, workspace: WorkspaceRecord) -> AuthorizationSection:
    return AuthorizationSection(
        statement=redact_report_text(AUTHORIZATION_STATEMENT),
        reference=(
            redact_report_text(workspace.authorization_ref)
            if workspace.authorization_ref
            else (
                redact_report_text(scope.authorization_reference)
                if scope.authorization_reference
                else None
            )
        ),
        confirmed=scope.authorization_confirmed,
        scope_digest=redact_report_text(scope.digest),
        allow_domains=_domain_rules(scope.allow_domains),
        allow_ips=tuple(redact_report_text(str(network)) for network in scope.allow_ips),
        allow_ports=(
            tuple(str(port) for port in sorted(scope.allow_ports))
            if scope.allow_ports is not None
            else None
        ),
        allow_schemes=tuple(sorted(scope.allow_schemes)),
        allow_methods=tuple(sorted(scope.allow_methods)),
        deny_domains=_domain_rules(scope.deny_domains),
        deny_ips=tuple(redact_report_text(str(network)) for network in scope.deny_ips),
    )


def _methodology(scan: ScanRecord | None) -> tuple[MethodologyStep, ...]:
    if scan is not None:
        collection = (
            f"Scan {redact_report_text(scan.id)} ran profile "
            f"{redact_report_text(scan.profile)} against {redact_report_text(scan.target)} "
            f"using the {redact_report_text(scan.command)} command."
        )
    else:
        collection = (
            "No scan is recorded in this workspace; the report summarizes the current stored "
            "inventory only."
        )
    return (
        MethodologyStep(
            title="Inventory",
            description=(
                "Workspace assets and findings were read from the local SQLite store without "
                "modifying scan state."
            ),
        ),
        MethodologyStep(title="Collection", description=collection),
        MethodologyStep(
            title="Scope enforcement",
            description=(
                "Every active network operation was validated against the recorded scope policy "
                "before execution, including redirects and resolved addresses."
            ),
        ),
        MethodologyStep(
            title="Confidence",
            description=(
                "Findings record observations and inference with explicit severity and "
                "confidence; severity alone is not a claim of exploitability."
            ),
        ),
        MethodologyStep(
            title="Redaction",
            description=(
                "Credential-shaped values, sensitive mapping keys, and sensitive URL query "
                "parameters were redacted before rendering."
            ),
        ),
    )


def _limitations(
    *,
    scan: ScanRecord | None,
    total_assets: int,
    total_findings: int,
    truncated_assets: bool,
    truncated_findings: bool,
    max_assets: int,
    max_findings: int,
) -> tuple[str, ...]:
    items = [
        (
            "Reconnaissance results reflect only the modules and wordlists executed during "
            "the recorded scans; unrun checks may reveal additional assets or findings."
        ),
        (
            "Passive and third-party sources can be stale or incomplete; absence of an asset "
            "is not proof of nonexistence."
        ),
        (
            "Findings describe observations and potential issues; they are not proof of "
            "exploitability and should be validated by an authorized analyst."
        ),
        (
            "Scope decisions and authorization apply to the workspace scope digest recorded "
            "at report time; historical scans retain their own scope digest."
        ),
    ]
    if scan is None:
        items.append(
            "No scan is recorded in this workspace; summary counts reflect the current "
            "stored inventory only."
        )
    elif scan.status is not ScanStatus.COMPLETED:
        items.append(
            f"Selected scan status is '{scan.status.value}'; results may be partial or in progress."
        )
    if truncated_assets:
        items.append(f"Asset listing was capped at {max_assets} of {total_assets} stored assets.")
    if truncated_findings:
        items.append(
            f"Finding listing was capped at {max_findings} of {total_findings} stored findings."
        )
    return tuple(redact_report_text(item) for item in items)


def _tool_versions(
    scan: ScanRecord | None, override: Mapping[str, str] | None
) -> ToolVersionsSection:
    if override is not None:
        pairs = sorted(override.items())
    else:
        app_version = scan.tool_version if scan and scan.tool_version else __version__
        pairs = sorted(
            {
                "reconforge": app_version,
                "python": platform.python_version(),
                "report_schema": str(SCHEMA_VERSION),
            }.items()
        )
    return ToolVersionsSection(
        items=tuple(
            ToolVersion(
                name=redact_report_text(str(name)),
                version=redact_report_text(str(version)),
            )
            for name, version in pairs
        )
    )
