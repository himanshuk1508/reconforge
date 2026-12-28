"""Report building, redaction, rendering, and atomic output tests."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reconforge.core.errors import ReportError, ScanNotFound, ValidationError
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
    SCHEMA_VERSION,
    ReportBuilder,
    normalize_comparison_format,
    normalize_report_format,
    render_csv,
    render_html,
    render_json,
    render_markdown,
    render_report,
    write_atomic,
)
from reconforge.reporting.csv_export import CSV_COLUMNS, guard_formula
from reconforge.reporting.document import (
    AppendixSection,
    AssetsSection,
    AuthorizationSection,
    FindingItem,
    FindingsSection,
    LimitationsSection,
    ReportDocument,
    SummarySection,
    ToolVersionsSection,
    WorkspaceSection,
)
from reconforge.reporting.markdown_report import escape_markdown_cell, escape_markdown_text
from reconforge.reporting.redact import MAX_REPORT_STRING, redact_report_text, redact_value
from reconforge.storage import AuditLog, ScanRecord, Storage, WorkspaceRecord
from tests.support import make_scope

FIXED_CREATED = datetime(2026, 1, 10, 9, 0, tzinfo=UTC)
FIXED_UPDATED = datetime(2026, 1, 11, 9, 0, tzinfo=UTC)
FIXED_STARTED = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
FIXED_FINISHED = FIXED_STARTED + timedelta(seconds=30)
FIXED_GENERATED = datetime(2026, 1, 16, 12, 0, tzinfo=UTC)
FIXED_TOOL_VERSIONS = {
    "python": "3.12.0",
    "reconforge": "0.1.0-test",
    "report_schema": "1",
}
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "reporting"


def _open_storage(tmp_path: Path) -> Storage:
    state = tmp_path / "state"
    return Storage.open(
        state / "reconforge.db",
        audit_log=AuditLog(state / "audit.jsonl"),
    )


async def _create_workspace(
    storage: Storage,
    *,
    name: str = "Acme Lab",
    slug: str = "acme-lab",
    workspace_id: str = "ws_fixed",
    scope_domains: tuple[str, ...] = ("example.com",),
) -> tuple[WorkspaceRecord, object]:
    scope = make_scope(
        domains=scope_domains,
        ips=("93.184.216.0/24",),
        deny_domains=("deny.example.com",),
        ports=(80, 443),
    )
    record = WorkspaceRecord(
        id=workspace_id,
        name=name,
        slug=slug,
        created_at=FIXED_CREATED,
        updated_at=FIXED_UPDATED,
        scope_json=scope.to_dict(),
        scope_digest=scope.digest,
        authorization_ref="TICKET-123",
    )
    await storage.create_workspace(record)
    return record, scope


def _scan_record(
    workspace_id: str,
    *,
    scan_id: str = "scan_fixed",
    started_at: datetime = FIXED_STARTED,
    finished_at: datetime | None = None,
    status: ScanStatus = ScanStatus.RUNNING,
    target: str = "example.com",
    tool_version: str = "0.1.0-test",
) -> ScanRecord:
    return ScanRecord(
        id=scan_id,
        workspace_id=workspace_id,
        command="scan",
        profile="safe",
        target=target,
        status=status,
        started_at=started_at,
        finished_at=finished_at,
        profile_json={"name": "safe"},
        scope_json={"allow": {"domains": ["example.com"]}},
        scope_digest="a" * 64,
        authorization_ref="TICKET-123",
        tool_version=tool_version,
    )


async def _persist(
    storage: Storage,
    *,
    workspace_id: str,
    scan_id: str,
    module: str,
    finished_at: datetime,
    assets: tuple[Asset, ...] = (),
    findings: tuple[Finding, ...] = (),
    metrics: dict[str, object] | None = None,
) -> None:
    result = ModuleResult.ok(
        module=module,
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=finished_at - timedelta(seconds=5),
        finished_at=finished_at,
        assets=assets,
        findings=findings,
        metrics=metrics or {},
    )
    await storage.persist_module_result(
        workspace_id=workspace_id,
        scan_id=scan_id,
        result=result,
    )


async def _build_risky_document(tmp_path: Path) -> tuple[ReportDocument, Storage, str]:
    storage = _open_storage(tmp_path)
    workspace, scope = await _create_workspace(storage)
    await storage.create_scan(_scan_record(workspace.id))

    assets = (
        Asset.create(
            AssetKind.DOMAIN,
            "example.com",
            attributes={"note": "owner=alice", "api_key": "asset-api-secret"},
        ),
        Asset.create(
            AssetKind.URL,
            "https://app.example.com/callback?token=url-token-secret&view=1",
            attributes={"authorization": "Bearer asset-bearer-secret"},
        ),
        Asset.create(AssetKind.SUBDOMAIN, "hidden.example.com", in_scope=False),
    )
    risky_finding = Finding(
        module="active.headers",
        type="headers.missing",
        title="Exposed <script>alert('x')</script> | admin",
        description="Line one\n\x1b[31mPassword=hunter2\x1b[0m [click](javascript:alert(1)) <b>raw</b>",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        asset_key="example.com",
        evidence={
            "api_key": "evidence-api-secret",
            "password": "evidence-password-secret",
            "url": "https://example.com/a?token=evidence-token&ok=1",
            "nested": {"client_secret": "nested-secret", "safe": "Bearer nested-bearer"},
            "count": 2,
        },
        references=("https://example.com/advisory?session=ref-session-secret",),
        tags=("exposure",),
    )
    long_finding = Finding(
        module="vuln.config",
        type="config.note",
        title="Long note",
        description=("L" * 4200) + " token=tail-secret",
        severity=Severity.INFO,
        confidence=Confidence.LOW,
    )
    await _persist(
        storage,
        workspace_id=workspace.id,
        scan_id="scan_fixed",
        module="passive.dns",
        finished_at=FIXED_FINISHED,
        assets=assets,
        findings=(risky_finding, long_finding),
        metrics={"requests": 12, "api_key": "metric-secret"},
    )
    await storage.finish_scan("scan_fixed", ScanStatus.COMPLETED, finished_at=FIXED_FINISHED)

    builder = ReportBuilder(storage)
    document = await builder.build(
        workspace,
        scope,
        generated_at=FIXED_GENERATED,
        tool_versions=FIXED_TOOL_VERSIONS,
    )
    return document, storage, "scan_fixed"


async def _build_deterministic_document(tmp_path: Path) -> ReportDocument:
    storage = _open_storage(tmp_path)
    try:
        scope = make_scope(
            domains=("example.com",),
            ips=("93.184.216.0/24",),
            deny_domains=("deny.example.com",),
            ports=(80, 443),
        )
        workspace = WorkspaceRecord(
            id="ws_fixed",
            name="Acme Lab",
            slug="acme-lab",
            created_at=FIXED_CREATED,
            updated_at=FIXED_UPDATED,
            scope_json=scope.to_dict(),
            scope_digest=scope.digest,
            authorization_ref="TICKET-123",
        )
        await storage.create_workspace(workspace)
        await storage.create_scan(_scan_record(workspace.id))
        assets = (
            Asset.create(
                AssetKind.DOMAIN,
                "example.com",
                attributes={"source": "passive"},
            ),
            Asset.create(AssetKind.SUBDOMAIN, "api.example.com"),
            Asset.create(AssetKind.URL, "https://api.example.com/v1?view=1"),
        )
        findings = (
            Finding(
                module="active.headers",
                type="headers.missing",
                title="Missing security header",
                description="The response omits Content-Security-Policy.",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                asset_key="example.com",
                evidence={"header": "content-security-policy"},
                references=("https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",),
                tags=("headers",),
            ),
            Finding(
                module="active.tls",
                type="tls.weak_protocol",
                title="Weak TLS protocol",
                description="The endpoint negotiated TLSv1.0.",
                severity=Severity.CRITICAL,
                confidence=Confidence.MEDIUM,
                asset_key="api.example.com",
                evidence={"protocol": "TLSv1.0"},
                tags=("tls",),
            ),
        )
        await _persist(
            storage,
            workspace_id=workspace.id,
            scan_id="scan_fixed",
            module="passive.dns",
            finished_at=FIXED_FINISHED,
            assets=assets,
            findings=findings,
            metrics={"records": 1, "requests": 2},
        )
        await storage.finish_scan("scan_fixed", ScanStatus.COMPLETED, finished_at=FIXED_FINISHED)
        builder = ReportBuilder(storage)
        return await builder.build(
            workspace,
            scope,
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
    finally:
        storage.close()


async def test_builder_redacts_secrets_controls_and_does_not_mutate_state(
    tmp_path: Path,
) -> None:
    document, storage, _ = await _build_risky_document(tmp_path)
    try:
        before_scan = await storage.require_scan("scan_fixed")
        before_assets = await storage.list_assets(document.workspace.id)
        before_findings = await storage.list_findings(document.workspace.id)
        before_runs = await storage.list_module_runs("scan_fixed")
        before_audit = await storage.list_audit(workspace_id=document.workspace.id)

        workspace_record = await storage.get_workspace(document.workspace.id)
        assert workspace_record is not None
        rebuilt = await ReportBuilder(storage).build(
            workspace_record,
            make_scope(
                domains=("example.com",),
                ips=("93.184.216.0/24",),
                deny_domains=("deny.example.com",),
                ports=(80, 443),
            ),
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert rebuilt == document
        assert await storage.require_scan("scan_fixed") == before_scan
        assert await storage.list_assets(document.workspace.id) == before_assets
        assert await storage.list_findings(document.workspace.id) == before_findings
        assert await storage.list_module_runs("scan_fixed") == before_runs
        assert await storage.list_audit(workspace_id=document.workspace.id) == before_audit
    finally:
        storage.close()

    assert document.schema_version == SCHEMA_VERSION == 1
    assert document.generated_at == FIXED_GENERATED
    assert document.workspace.id == "ws_fixed"
    assert document.workspace.authorization_ref == "TICKET-123"
    assert document.authorization.confirmed is True
    assert document.authorization.reference == "TICKET-123"
    assert document.authorization.allow_ports == ("80", "443")
    assert document.authorization.allow_methods == ("GET", "HEAD")
    assert document.scan is not None
    assert document.scan.status == "completed"
    assert document.scan.modules[0].metrics["api_key"] == "***"
    assert document.summary.assets == 3
    assert document.summary.findings == 2
    assert document.findings.counts_by_severity == {"critical": 1, "info": 1}

    critical = next(item for item in document.findings.items if item.severity == "critical")
    assert "Line one\nPassword=***" in critical.description
    assert "nested-bearer" not in json.dumps(critical.to_dict())
    assert critical.evidence["api_key"] == "***"
    assert critical.evidence["password"] == "***"
    assert critical.evidence["nested"]["client_secret"] == "***"
    assert critical.evidence["nested"]["safe"] == "Bearer ***"
    assert critical.evidence["url"] == "https://example.com/a?token=***&ok=1"
    assert critical.references == ("https://example.com/advisory?session=***",)
    assert document.assets.items[0].attributes["api_key"] == "***"
    assert document.assets.items[0].attributes["note"] == "owner=alice"

    long_item = next(item for item in document.findings.items if item.title == "Long note")
    assert len(long_item.description) == MAX_REPORT_STRING
    assert long_item.description.endswith("...")

    rendered = {
        "json": render_json(document),
        "markdown": render_markdown(document),
        "html": render_html(document),
        "csv": render_csv(document),
    }
    for secret in (
        "asset-api-secret",
        "url-token-secret",
        "asset-bearer-secret",
        "hunter2",
        "evidence-api-secret",
        "evidence-password-secret",
        "evidence-token",
        "nested-secret",
        "nested-bearer",
        "ref-session-secret",
        "metric-secret",
        "tail-secret",
    ):
        for name, text in rendered.items():
            assert secret not in text, f"{secret} leaked into {name} report"
    for name, text in rendered.items():
        assert "\x1b" not in text, f"control sequence leaked into {name} report"
    assert "***" in rendered["json"]


def test_redaction_helpers_handle_types_and_bounds() -> None:
    assert redact_report_text("Bearer abc.def") == "Bearer ***"
    assert redact_report_text("https://x.test/p?sig=abc123&ok=1") == (
        "https://x.test/p?sig=***&ok=1"
    )
    long_value = "a" * (MAX_REPORT_STRING + 50)
    assert len(redact_report_text(long_value)) == MAX_REPORT_STRING
    assert redact_report_text(long_value).endswith("...")
    assert redact_value(
        {
            "api_key": "secret",
            "nested": {"client_secret": "secret2", "value": "token=abc"},
            "items": ("password=hunter2", 3, None),
        }
    ) == {
        "api_key": "***",
        "nested": {"client_secret": "***", "value": "token=***"},
        "items": ["password=***", 3, None],
    }


async def test_builder_caps_truncation_and_pagination(tmp_path: Path) -> None:
    storage = _open_storage(tmp_path)
    try:
        workspace, scope = await _create_workspace(storage)
        await storage.create_scan(_scan_record(workspace.id))
        assets = tuple(
            Asset.create(AssetKind.SUBDOMAIN, f"host{index}.example.com") for index in range(5)
        )
        findings = tuple(
            Finding(
                module="test.module",
                type=f"test.{severity.value}",
                title=f"{severity.value} finding",
                description="description",
                severity=severity,
                confidence=Confidence.HIGH,
            )
            for severity in (
                Severity.INFO,
                Severity.LOW,
                Severity.MEDIUM,
                Severity.HIGH,
                Severity.CRITICAL,
            )
        )
        await _persist(
            storage,
            workspace_id=workspace.id,
            scan_id="scan_fixed",
            module="test.module",
            finished_at=FIXED_FINISHED,
            assets=assets,
            findings=findings,
        )
        await storage.finish_scan("scan_fixed", ScanStatus.COMPLETED, finished_at=FIXED_FINISHED)

        capped = await ReportBuilder(
            storage,
            page_size=1,
            max_assets=3,
            max_findings=2,
        ).build(
            workspace,
            scope,
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert capped.assets.total == 5
        assert len(capped.assets.items) == 3
        assert capped.assets.truncated is True
        assert capped.findings.total == 5
        assert len(capped.findings.items) == 2
        assert capped.findings.truncated is True
        assert [item.severity for item in capped.findings.items] == ["critical", "high"]
        assert capped.appendix.truncated_assets is True
        assert capped.appendix.truncated_findings is True
        assert any("capped at 3 of 5" in item for item in capped.limitations.items)
        assert any("capped at 2 of 5" in item for item in capped.limitations.items)
        assert capped.summary.assets == 5
        assert capped.summary.findings == 5

        complete = await ReportBuilder(
            storage,
            page_size=2,
            max_assets=5,
            max_findings=5,
        ).build(
            workspace,
            scope,
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert complete.assets.truncated is False
        assert complete.findings.truncated is False
        assert len(complete.assets.items) == 5
        assert len(complete.findings.items) == 5
    finally:
        storage.close()


async def test_builder_scan_selection_missing_scan_and_empty_workspace(tmp_path: Path) -> None:
    storage = _open_storage(tmp_path)
    try:
        workspace, scope = await _create_workspace(storage)
        older_start = datetime(2026, 1, 12, 10, 0, tzinfo=UTC)
        newer_start = datetime(2026, 1, 14, 10, 0, tzinfo=UTC)
        await storage.create_scan(
            _scan_record(
                workspace.id,
                scan_id="scan_old",
                started_at=older_start,
                target="old.example.com",
            )
        )
        await storage.finish_scan(
            "scan_old", ScanStatus.COMPLETED, finished_at=older_start + timedelta(seconds=5)
        )
        await storage.create_scan(
            _scan_record(
                workspace.id,
                scan_id="scan_new",
                started_at=newer_start,
                target="new.example.com",
            )
        )
        await storage.finish_scan(
            "scan_new", ScanStatus.COMPLETED, finished_at=newer_start + timedelta(seconds=5)
        )

        builder = ReportBuilder(storage)
        latest = await builder.build(
            workspace,
            scope,
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert latest.scan is not None and latest.scan.id == "scan_new"
        assert latest.summary.scans == 2

        explicit = await builder.build(
            workspace,
            scope,
            scan_id="scan_old",
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert explicit.scan is not None and explicit.scan.id == "scan_old"

        with pytest.raises(ScanNotFound):
            await builder.build(workspace, scope, scan_id="scan_missing")

        active_old = await builder.build(
            await storage.create_workspace(
                WorkspaceRecord(
                    id="ws_other",
                    name="Other",
                    slug="other",
                    created_at=FIXED_CREATED,
                    updated_at=FIXED_UPDATED,
                    scope_json=scope.to_dict(),
                    scope_digest=scope.digest,
                )
            ),
            scope,
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert active_old.scan is None
        assert active_old.summary.scans == 0
        assert any("No scan is recorded" in item for item in active_old.limitations.items)
        assert any("No scan" in step.description for step in active_old.methodology)

        with pytest.raises(ScanNotFound):
            await builder.build(workspace, scope, scan_id="scan_in_other_workspace")
        empty_workspace = await storage.create_workspace(
            WorkspaceRecord(
                id="ws_empty",
                name="Empty",
                slug="empty",
                created_at=FIXED_CREATED,
                updated_at=FIXED_UPDATED,
                scope_json=scope.to_dict(),
                scope_digest=scope.digest,
            )
        )
        empty = await builder.build(
            empty_workspace,
            scope,
            generated_at=FIXED_GENERATED,
            tool_versions=FIXED_TOOL_VERSIONS,
        )
        assert empty.scan is None
        assert empty.assets.items == ()
        assert empty.findings.items == ()
        empty_html = render_html(empty)
        assert "No scan is recorded in this workspace." in empty_html
        assert "No assets are stored in this workspace." in empty_html
        assert "No findings are stored in this workspace." in empty_html
    finally:
        storage.close()

    with pytest.raises(ValueError):
        ReportBuilder(storage, page_size=0)
    with pytest.raises(ValueError):
        ReportBuilder(storage, max_assets=0)
    with pytest.raises(ValueError):
        ReportBuilder(storage, max_findings=0)
    with pytest.raises(ValueError):
        await ReportBuilder(storage).build(
            workspace,
            scope,
            generated_at=datetime.fromisoformat("2026-01-01T00:00:00"),
        )


def test_markdown_escaping_prevents_raw_html_and_table_breaks() -> None:
    assert escape_markdown_cell("a|b") == "a\\|b"
    escaped = escape_markdown_text("<script>alert(1)</script>\n[link]")
    assert "<script>" not in escaped
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in escaped
    assert "\n" not in escaped
    assert "&#91;link&#93;" in escaped
    assert escape_markdown_text("line\r\nnext") == "line next"


async def test_markdown_html_csv_renderers_are_safe(tmp_path: Path) -> None:
    document, storage, _ = await _build_risky_document(tmp_path)
    storage.close()

    markdown = render_markdown(document)
    assert "<script>" not in markdown
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in markdown
    assert "<b>raw</b>" not in markdown
    assert "&lt;b&gt;raw&lt;/b&gt;" in markdown
    assert " | admin" in markdown
    assert not re.search(r"<(?:script|img|iframe|b|a)\b", markdown)

    html = render_html(document)
    assert '<meta http-equiv="Content-Security-Policy"' in html
    assert "default-src 'none'" in html
    assert "style-src 'unsafe-inline'" in html
    assert "<script" not in html
    assert "<link" not in html
    assert "<img" not in html
    assert "<iframe" not in html
    assert "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;" in html
    assert "&lt;b&gt;raw&lt;/b&gt;" in html
    assert "<b>raw</b>" not in html
    assert "http://" not in html
    assert 'src="http' not in html
    assert "<style>" in html

    csv_text = render_csv(document)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(rows[0]) == CSV_COLUMNS
    assert len(rows) == 1 + len(document.assets.items) + len(document.findings.items)
    assert render_csv(document, bom=True).startswith("\ufeff")
    assert not render_csv(document, bom=True).lstrip("\ufeff").startswith("\ufeff")


def test_csv_formula_guard_and_export_neutralization(tmp_path: Path) -> None:
    assert guard_formula("=SUM(A1)") == "'=SUM(A1)"
    assert guard_formula("+1") == "'+1"
    assert guard_formula("-1") == "'-1"
    assert guard_formula("@cmd") == "'@cmd"
    assert guard_formula("\t=1") == "'\t=1"
    assert guard_formula(" =1") == "' =1"
    assert guard_formula("\u00a0=1") == "'\u00a0=1"
    assert guard_formula("plain") == "plain"

    document = ReportDocument(
        schema_version=SCHEMA_VERSION,
        generated_at=FIXED_GENERATED,
        workspace=WorkspaceSection(
            id="ws_1",
            name="Acme",
            slug="acme",
            created_at=FIXED_CREATED,
            updated_at=FIXED_UPDATED,
            authorization_ref="TICKET-1",
            scope_digest="a" * 64,
        ),
        authorization=AuthorizationSection(
            statement="Authorized testing only.",
            reference="TICKET-1",
            confirmed=True,
            scope_digest="a" * 64,
            allow_domains=(),
            allow_ips=(),
            allow_ports=None,
            allow_schemes=("http", "https"),
            allow_methods=("GET", "HEAD"),
            deny_domains=(),
            deny_ips=(),
        ),
        scan=None,
        methodology=(),
        summary=SummarySection(
            scans=0,
            assets=0,
            findings=1,
            assets_by_kind={},
            findings_by_severity={"critical": 1},
            module_statuses={},
        ),
        assets=AssetsSection(total=0, truncated=False, counts_by_kind={}, items=()),
        findings=FindingsSection(
            total=1,
            truncated=False,
            counts_by_severity={"critical": 1},
            items=(
                FindingItem(
                    severity="critical",
                    confidence="high",
                    module="test.module",
                    type="test.type",
                    title="=1+1",
                    description="+danger",
                    asset_key=None,
                    first_seen=FIXED_CREATED,
                    last_seen=FIXED_UPDATED,
                    evidence={},
                    references=("-ref",),
                    tags=("@cmd",),
                ),
            ),
        ),
        limitations=LimitationsSection(items=()),
        tool_versions=ToolVersionsSection(items=()),
        appendix=AppendixSection(
            redaction_applied=True,
            max_assets=10,
            max_findings=10,
            truncated_assets=False,
            truncated_findings=False,
            notes=(),
        ),
    )
    rendered = render_csv(document)
    rows = list(csv.reader(io.StringIO(rendered)))
    finding_row = rows[1]
    by_column = dict(zip(CSV_COLUMNS, finding_row, strict=True))
    assert by_column["title"] == "'=1+1"
    assert by_column["description"] == "'+danger"
    assert by_column["tags"] == "'@cmd"
    assert by_column["references"] == "'-ref"


def test_format_normalization_and_dispatch(tmp_path: Path) -> None:
    assert normalize_report_format("MD") == "markdown"
    assert normalize_report_format(" json ") == "json"
    assert normalize_comparison_format("md") == "markdown"
    with pytest.raises(ValidationError):
        normalize_report_format("pdf")
    with pytest.raises(ValidationError):
        normalize_comparison_format("html")
    assert render_report.__name__ == "render_report"


def test_write_atomic_is_private_and_requires_force(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "report.json"
    written = write_atomic(target, "first\n")
    assert written == target
    assert target.read_text(encoding="utf-8") == "first\n"
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
    assert [path.name for path in target.parent.iterdir()] == ["report.json"]

    with pytest.raises(ReportError):
        write_atomic(target, "second\n")
    assert target.read_text(encoding="utf-8") == "first\n"

    write_atomic(target, "second\n", force=True)
    assert target.read_text(encoding="utf-8") == "second\n"

    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(ReportError):
        write_atomic(directory, "content", force=True)


async def test_golden_report_files(tmp_path: Path) -> None:
    document = await _build_deterministic_document(tmp_path)
    expectations = {
        "json": FIXTURE_DIR / "report.json",
        "markdown": FIXTURE_DIR / "report.md",
        "html": FIXTURE_DIR / "report.html",
        "csv": FIXTURE_DIR / "report.csv",
    }
    for output_format, fixture in expectations.items():
        rendered = render_report(document, output_format).replace("\r\n", "\n")
        expected = fixture.read_text(encoding="utf-8").replace("\r\n", "\n")
        assert rendered == expected, f"{output_format} golden mismatch"
    parsed = json.loads(render_json(document))
    assert parsed["kind"] == "reconforge.report"
    assert parsed["schema_version"] == 1
