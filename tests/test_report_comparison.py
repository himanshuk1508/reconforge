"""Deterministic scan comparison tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reconforge.core.errors import ScanNotFound, ValidationError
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
from reconforge.reporting import (
    ScanComparator,
    normalize_comparison_format,
    render_comparison,
)
from reconforge.reporting.comparison import (
    COMPARISON_KIND,
    COMPARISON_SCHEMA_VERSION,
    render_comparison_json,
    render_comparison_markdown,
)
from reconforge.storage import AuditLog, ScanRecord, Storage, WorkspaceRecord
from tests.support import make_scope

BASELINE_START = datetime(2026, 1, 10, 10, 0, tzinfo=UTC)
BASELINE_FINISH = BASELINE_START + timedelta(minutes=5)
CURRENT_START = datetime(2026, 1, 20, 10, 0, tzinfo=UTC)
CURRENT_FINISH = CURRENT_START + timedelta(minutes=5)
CREATED = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)


def _open_storage(tmp_path: Path) -> Storage:
    state = tmp_path / "state"
    return Storage.open(
        state / "reconforge.db",
        audit_log=AuditLog(state / "audit.jsonl"),
    )


async def _seed_two_scans(
    tmp_path: Path,
) -> tuple[Storage, WorkspaceRecord]:
    storage = _open_storage(tmp_path)
    scope = make_scope()
    workspace = WorkspaceRecord(
        id="ws_compare",
        name="Compare Lab",
        slug="compare-lab",
        created_at=CREATED,
        updated_at=CREATED,
        scope_json=scope.to_dict(),
        scope_digest=scope.digest,
        authorization_ref="TICKET-COMPARE",
    )
    await storage.create_workspace(workspace)
    for scan_id, started, finished in (
        ("scan_base", BASELINE_START, BASELINE_FINISH),
        ("scan_curr", CURRENT_START, CURRENT_FINISH),
    ):
        await storage.create_scan(
            ScanRecord(
                id=scan_id,
                workspace_id=workspace.id,
                command="scan",
                profile="safe",
                target="example.com",
                status=ScanStatus.RUNNING,
                started_at=started,
                finished_at=None,
                scope_digest=scope.digest,
                authorization_ref="TICKET-COMPARE",
            )
        )
        await storage.finish_scan(scan_id, ScanStatus.COMPLETED, finished_at=finished)

    shared_finding = Finding(
        module="active.headers",
        type="headers.missing",
        title="Shared finding",
        description="Present in both scans.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        asset_key="example.com",
        evidence={"header": "content-security-policy"},
    )
    baseline_only = Finding(
        module="active.tls",
        type="tls.expired",
        title="Baseline only",
        description="Expired certificate.",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        asset_key="old.example.com",
        evidence={"days": 3},
    )
    current_only = Finding(
        module="fuzz.discovery",
        type="fuzz.hit",
        title="Current | only",
        description="token=compare-secret exposed",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        asset_key="new.example.com",
        evidence={"path": "/admin"},
    )

    baseline_assets = (
        Asset.create(AssetKind.DOMAIN, "example.com"),
        Asset.create(AssetKind.SUBDOMAIN, "old.example.com"),
    )
    current_assets = (
        Asset.create(AssetKind.DOMAIN, "example.com"),
        Asset.create(AssetKind.HOST, "new.example.com"),
    )
    baseline_result = ModuleResult.ok(
        module="passive.dns",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=BASELINE_START,
        finished_at=BASELINE_FINISH,
        assets=baseline_assets,
        findings=(shared_finding, baseline_only),
    )
    current_result = ModuleResult.ok(
        module="passive.dns",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=CURRENT_START,
        finished_at=CURRENT_FINISH,
        assets=current_assets,
        findings=(shared_finding, current_only),
    )
    await storage.persist_module_result(
        workspace_id=workspace.id,
        scan_id="scan_base",
        result=baseline_result,
    )
    await storage.persist_module_result(
        workspace_id=workspace.id,
        scan_id="scan_curr",
        result=current_result,
    )
    return storage, workspace


async def test_compare_exact_assets_heuristic_findings_and_determinism(
    tmp_path: Path,
) -> None:
    storage, workspace = await _seed_two_scans(tmp_path)
    try:
        comparator = ScanComparator(storage)
        document = await comparator.compare(
            workspace,
            baseline_id="scan_base",
            current_id="scan_curr",
        )

        assert document.schema_version == COMPARISON_SCHEMA_VERSION == 1
        assert document.workspace.id == workspace.id
        assert document.baseline.id == "scan_base"
        assert document.current.id == "scan_curr"
        assert document.summary.new_assets == 1
        assert document.summary.resolved_assets == 1
        assert document.summary.persistent_assets == 1
        assert document.summary.new_findings == 1
        assert document.summary.resolved_findings == 1
        assert document.summary.persistent_findings == 1
        assert [item.value for item in document.assets.new] == ["new.example.com"]
        assert [item.value for item in document.assets.resolved] == ["old.example.com"]
        assert [item.value for item in document.assets.persistent] == ["example.com"]
        assert [item.title for item in document.findings.new] == ["Current | only"]
        assert [item.title for item in document.findings.resolved] == ["Baseline only"]
        assert [item.title for item in document.findings.persistent] == ["Shared finding"]

        data = document.to_dict()
        assert data["kind"] == COMPARISON_KIND
        assert "generated_at" not in data
        assert "generated_at" not in json.loads(render_comparison_json(document))

        first_json = render_comparison_json(document)
        second_json = render_comparison_json(
            await comparator.compare(workspace, baseline_id="scan_base", current_id="scan_curr")
        )
        assert first_json == second_json
        assert render_comparison(document, "md") == render_comparison_markdown(document)
        assert render_comparison(document, "json") == first_json
        markdown = render_comparison_markdown(document)
        assert "Current \\| only" in markdown
        assert "compare-secret" not in first_json
        assert "compare-secret" not in markdown
        assert "token=***" in first_json

        paged = await ScanComparator(storage, page_size=1).compare(
            workspace,
            baseline_id="scan_base",
            current_id="scan_curr",
        )
        assert paged.to_dict() == document.to_dict()
    finally:
        storage.close()


async def test_compare_truncation_and_validation_errors(tmp_path: Path) -> None:
    storage, workspace = await _seed_two_scans(tmp_path)
    try:
        truncated = await ScanComparator(storage, page_size=1, max_items=1).compare(
            workspace,
            baseline_id="scan_base",
            current_id="scan_curr",
        )
        assert truncated.summary.assets_truncated is True
        assert truncated.summary.findings_truncated is True
        assert any("capped at 1 assets per scan" in item for item in truncated.limitations)
        assert any("capped at 1 stored findings" in item for item in truncated.limitations)
        assert "Truncated: assets yes, findings yes" in render_comparison_markdown(truncated)

        comparator = ScanComparator(storage)
        with pytest.raises(ValidationError):
            await comparator.compare(workspace, baseline_id="scan_base", current_id="scan_base")
        with pytest.raises(ValidationError):
            await comparator.compare(workspace, baseline_id="scan_curr", current_id="scan_base")
        with pytest.raises(ScanNotFound):
            await comparator.compare(workspace, baseline_id="scan_base", current_id="scan_missing")

        other = WorkspaceRecord(
            id="ws_other_compare",
            name="Other",
            slug="other-compare",
            created_at=CREATED,
            updated_at=CREATED,
            scope_json=workspace.scope_json,
            scope_digest=workspace.scope_digest,
        )
        await storage.create_workspace(other)
        await storage.create_scan(
            ScanRecord(
                id="scan_other",
                workspace_id=other.id,
                command="scan",
                profile="safe",
                target="example.com",
                status=ScanStatus.COMPLETED,
                started_at=CURRENT_START,
                finished_at=CURRENT_FINISH,
                scope_digest=workspace.scope_digest,
            )
        )
        with pytest.raises(ValidationError):
            await comparator.compare(workspace, baseline_id="scan_base", current_id="scan_other")
    finally:
        storage.close()

    with pytest.raises(ValueError):
        ScanComparator(storage, page_size=0)
    with pytest.raises(ValueError):
        ScanComparator(storage, max_items=0)
    assert normalize_comparison_format("MD") == "markdown"
    with pytest.raises(ValidationError):
        normalize_comparison_format("pdf")
