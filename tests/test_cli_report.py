"""End-to-end tests for ``report`` and ``workspace cleanup`` commands."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from reconforge.cli.main import app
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
from reconforge.reporting.csv_export import CSV_COLUMNS
from reconforge.storage import AuditLog, ReportRecord, ScanRecord, Storage

runner = CliRunner()


def _env(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }


def _scope_file(tmp_path: Path) -> Path:
    path = tmp_path / "scope.yml"
    path.write_text(
        "version: 1\n"
        "authorization:\n"
        "  reference: TICKET-CLI\n"
        "  confirmed: true\n"
        "allow:\n"
        "  domains: [example.com]\n"
        "  methods: [GET, HEAD]\n",
        encoding="utf-8",
    )
    return path


def _db_path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "reconforge" / "reconforge.db"


def _audit_path(tmp_path: Path) -> Path:
    return tmp_path / "state" / "reconforge" / "audit.jsonl"


def _workspace_path(tmp_path: Path, slug: str = "acme-lab") -> Path:
    return tmp_path / "data" / "reconforge" / "workspaces" / slug


def _create_workspace(tmp_path: Path) -> dict[str, str]:
    env = _env(tmp_path)
    created = runner.invoke(
        app,
        ["workspace", "create", "Acme Lab", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )
    assert created.exit_code == 0, created.output
    return env


def _open_storage(tmp_path: Path) -> Storage:
    return Storage.open(
        _db_path(tmp_path),
        audit_log=AuditLog(_audit_path(tmp_path)),
    )


def _module_result(
    *,
    module: str,
    finished_at: datetime,
    assets: tuple[Asset, ...] = (),
    findings: tuple[Finding, ...] = (),
) -> ModuleResult:
    return ModuleResult.ok(
        module=module,
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=finished_at - timedelta(seconds=5),
        finished_at=finished_at,
        assets=assets,
        findings=findings,
        metrics={"requests": 1},
    )


async def _seed_single_scan(tmp_path: Path, *, slug: str = "acme-lab") -> str:
    storage = _open_storage(tmp_path)
    try:
        workspace = await storage.require_workspace(slug)
        started = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
        finished = started + timedelta(seconds=30)
        await storage.create_scan(
            ScanRecord(
                id="scan_older",
                workspace_id=workspace.id,
                command="scan",
                profile="safe",
                target="example.com",
                status=ScanStatus.RUNNING,
                started_at=started - timedelta(days=1),
                scope_digest=workspace.scope_digest,
                authorization_ref=workspace.authorization_ref,
                tool_version="0.1.0-test",
            )
        )
        await storage.finish_scan(
            "scan_older",
            ScanStatus.COMPLETED,
            finished_at=started - timedelta(days=1) + timedelta(seconds=30),
        )
        await storage.create_scan(
            ScanRecord(
                id="scan_cli",
                workspace_id=workspace.id,
                command="scan",
                profile="safe",
                target="example.com",
                status=ScanStatus.RUNNING,
                started_at=started,
                scope_digest=workspace.scope_digest,
                authorization_ref=workspace.authorization_ref,
                tool_version="0.1.0-test",
            )
        )
        finding = Finding(
            module="active.headers",
            type="headers.missing",
            title="<script>alert(1)</script>",
            description="password=cli-password exposed",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            asset_key="example.com",
            evidence={"api_key": "cli-evidence-secret"},
            tags=("headers",),
        )
        second = Finding(
            module="fuzz.discovery",
            type="fuzz.hit",
            title="=1+1",
            description="+danger",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
        )
        await storage.persist_module_result(
            workspace_id=workspace.id,
            scan_id="scan_cli",
            result=_module_result(
                module="active.headers",
                finished_at=finished,
                assets=(
                    Asset.create(
                        AssetKind.DOMAIN,
                        "example.com",
                        attributes={"api_key": "cli-asset-secret"},
                    ),
                    Asset.create(AssetKind.SUBDOMAIN, "api.example.com"),
                ),
                findings=(finding, second),
            ),
        )
        await storage.finish_scan("scan_cli", ScanStatus.COMPLETED, finished_at=finished)
        return workspace.id
    finally:
        storage.close()


async def _seed_two_scans(tmp_path: Path) -> str:
    storage = _open_storage(tmp_path)
    try:
        workspace = await storage.require_workspace("acme-lab")
        baseline_start = datetime(2026, 1, 10, 10, 0, tzinfo=UTC)
        baseline_finish = baseline_start + timedelta(minutes=5)
        current_start = datetime(2026, 1, 20, 10, 0, tzinfo=UTC)
        current_finish = current_start + timedelta(minutes=5)
        for scan_id, started, finished in (
            ("scan_base", baseline_start, baseline_finish),
            ("scan_curr", current_start, current_finish),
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
                    scope_digest=workspace.scope_digest,
                    authorization_ref=workspace.authorization_ref,
                )
            )
            await storage.finish_scan(scan_id, ScanStatus.COMPLETED, finished_at=finished)
        shared = Finding(
            module="active.headers",
            type="headers.missing",
            title="Shared finding",
            description="Present in both scans.",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            asset_key="example.com",
        )
        base_only = Finding(
            module="active.tls",
            type="tls.expired",
            title="Baseline only",
            description="Expired certificate.",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
        )
        curr_only = Finding(
            module="fuzz.discovery",
            type="fuzz.hit",
            title="Current | only",
            description="token=compare-secret exposed",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
        )
        await storage.persist_module_result(
            workspace_id=workspace.id,
            scan_id="scan_base",
            result=_module_result(
                module="passive.dns",
                finished_at=baseline_finish,
                assets=(
                    Asset.create(AssetKind.DOMAIN, "example.com"),
                    Asset.create(AssetKind.SUBDOMAIN, "old.example.com"),
                ),
                findings=(shared, base_only),
            ),
        )
        await storage.persist_module_result(
            workspace_id=workspace.id,
            scan_id="scan_curr",
            result=_module_result(
                module="passive.dns",
                finished_at=current_finish,
                assets=(
                    Asset.create(AssetKind.DOMAIN, "example.com"),
                    Asset.create(AssetKind.HOST, "new.example.com"),
                ),
                findings=(shared, curr_only),
            ),
        )
        return workspace.id
    finally:
        storage.close()


def test_report_generate_formats_redaction_and_overwrite(tmp_path: Path) -> None:
    env = _create_workspace(tmp_path)
    asyncio.run(_seed_single_scan(tmp_path))

    generated = runner.invoke(
        app,
        ["--json", "report", "generate", "--format", "json"],
        env=env,
    )
    assert generated.exit_code == 0, generated.output
    payload = json.loads(generated.stdout)
    assert payload["ok"] is True
    assert payload["scan_id"] == "scan_cli"
    assert payload["truncated"] == {"assets": False, "findings": False}
    report = payload["report"]
    assert report["format"] == "json"
    assert report["workspace_id"]
    report_path = Path(report["path"])
    assert report_path.is_file()
    assert report_path.parent == (_workspace_path(tmp_path) / "reports").resolve()
    assert report_path.name.startswith("report-scan_cli-")
    if os.name == "posix":
        assert report_path.stat().st_mode & 0o777 == 0o600
    text = report_path.read_text(encoding="utf-8")
    assert "cli-evidence-secret" not in text
    assert "cli-asset-secret" not in text
    assert "cli-password" not in text
    parsed = json.loads(text)
    assert parsed["kind"] == "reconforge.report"
    assert parsed["scan"]["id"] == "scan_cli"

    outputs = tmp_path / "out"
    for fmt, name, marker in (
        ("md", "report.md", "# ReconForge Report: Acme Lab"),
        ("html", "report.html", "Content-Security-Policy"),
        ("csv", "report.csv", ",".join(CSV_COLUMNS)),
    ):
        target = outputs / name
        result = runner.invoke(
            app,
            [
                "report",
                "generate",
                "--format",
                fmt,
                "--output",
                str(target),
            ],
            env=env,
        )
        assert result.exit_code == 0, result.output
        assert target.is_file()
        content = target.read_text(encoding="utf-8")
        assert marker in content
        assert "cli-evidence-secret" not in content
        assert "cli-password" not in content
        if fmt == "html":
            assert "<script>alert(1)</script>" not in content
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
        if fmt == "csv":
            assert "'=1+1" in content
            assert "'+danger" in content

    existing = outputs / "report.md"
    blocked = runner.invoke(
        app,
        ["--json", "report", "generate", "--format", "md", "--output", str(existing)],
        env=env,
    )
    assert blocked.exit_code == 1
    error = json.loads(blocked.stderr)
    assert error["error"]["code"] == "report.error"

    overwritten = runner.invoke(
        app,
        [
            "--json",
            "report",
            "generate",
            "--format",
            "markdown",
            "--output",
            str(existing),
            "--force",
        ],
        env=env,
    )
    assert overwritten.exit_code == 0, overwritten.output

    streamed = runner.invoke(
        app,
        ["report", "generate", "--format", "json", "--output", "-"],
        env=env,
    )
    assert streamed.exit_code == 0
    streamed_payload = json.loads(streamed.stdout)
    assert streamed_payload["kind"] == "reconforge.report"

    selected = runner.invoke(
        app,
        [
            "--json",
            "report",
            "generate",
            "--format",
            "json",
            "--scan",
            "scan_older",
            "--max-assets",
            "1",
            "--output",
            "-",
        ],
        env=env,
    )
    assert selected.exit_code == 0
    selected_payload = json.loads(selected.stdout)
    assert selected_payload["scan"]["id"] == "scan_older"
    assert selected_payload["assets"]["truncated"] is True
    assert len(selected_payload["assets"]["items"]) == 1

    capped = runner.invoke(
        app,
        [
            "report",
            "generate",
            "--format",
            "json",
            "--scan",
            "scan_cli",
            "--max-assets",
            "1",
            "--max-findings",
            "1",
            "--output",
            "-",
        ],
        env=env,
    )
    assert capped.exit_code == 0
    capped_payload = json.loads(capped.stdout)
    assert capped_payload["assets"]["truncated"] is True
    assert len(capped_payload["assets"]["items"]) == 1
    assert capped_payload["findings"]["truncated"] is True
    assert len(capped_payload["findings"]["items"]) == 1

    missing_scan = runner.invoke(
        app,
        ["--json", "report", "generate", "--scan", "missing", "--output", "-"],
        env=env,
    )
    assert missing_scan.exit_code == 1
    assert json.loads(missing_scan.stderr)["error"]["code"] == "scan.not_found"

    bad_format = runner.invoke(
        app,
        ["--json", "report", "generate", "--format", "pdf"],
        env=env,
    )
    assert bad_format.exit_code == 2
    assert json.loads(bad_format.stderr)["error"]["code"] == "input.invalid"

    actions = [record.action for record in AuditLog(_audit_path(tmp_path)).read()]
    assert actions.count("report.generated") >= 5
    storage = _open_storage(tmp_path)
    try:
        reports = asyncio.run(storage.list_reports(report["workspace_id"]))
        assert any(item.id == report["id"] for item in reports)
        assert any(item.path == str(report_path) for item in reports)
    finally:
        storage.close()


def test_report_compare_streams_writes_and_validates(tmp_path: Path) -> None:
    env = _create_workspace(tmp_path)
    workspace_id = asyncio.run(_seed_two_scans(tmp_path))

    streamed_md = runner.invoke(
        app,
        ["report", "compare", "--baseline", "scan_base", "--current", "scan_curr"],
        env=env,
    )
    assert streamed_md.exit_code == 0, streamed_md.output
    assert "# ReconForge Scan Comparison: Acme Lab" in streamed_md.stdout
    assert "Current \\| only" in streamed_md.stdout
    assert "compare-secret" not in streamed_md.stdout

    streamed_json = runner.invoke(
        app,
        ["--json", "report", "compare", "--baseline", "scan_base", "--current", "scan_curr"],
        env=env,
    )
    assert streamed_json.exit_code == 0
    payload = json.loads(streamed_json.stdout)
    assert payload["kind"] == "reconforge.comparison"
    assert "generated_at" not in payload
    assert payload["summary"]["assets"] == {"new": 1, "resolved": 1, "persistent": 1}
    assert payload["summary"]["findings"] == {"new": 1, "resolved": 1, "persistent": 1}

    output = tmp_path / "comparison.json"
    written = runner.invoke(
        app,
        [
            "--json",
            "report",
            "compare",
            "--baseline",
            "scan_base",
            "--current",
            "scan_curr",
            "--format",
            "json",
            "--output",
            str(output),
        ],
        env=env,
    )
    assert written.exit_code == 0, written.output
    summary = json.loads(written.stdout)
    assert summary["ok"] is True
    assert summary["report"]["format"] == "comparison-json"
    assert Path(summary["report"]["path"]) == output.resolve()
    assert output.read_text(encoding="utf-8") == streamed_json.stdout
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600

    blocked = runner.invoke(
        app,
        [
            "--json",
            "report",
            "compare",
            "--baseline",
            "scan_base",
            "--current",
            "scan_curr",
            "--format",
            "json",
            "--output",
            str(output),
        ],
        env=env,
    )
    assert blocked.exit_code == 1
    assert json.loads(blocked.stderr)["error"]["code"] == "report.error"

    same_scan = runner.invoke(
        app,
        ["--json", "report", "compare", "--baseline", "scan_base", "--current", "scan_base"],
        env=env,
    )
    assert same_scan.exit_code == 2
    assert json.loads(same_scan.stderr)["error"]["code"] == "input.invalid"

    reversed_scans = runner.invoke(
        app,
        ["--json", "report", "compare", "--baseline", "scan_curr", "--current", "scan_base"],
        env=env,
    )
    assert reversed_scans.exit_code == 2

    missing = runner.invoke(
        app,
        ["--json", "report", "compare", "--baseline", "scan_base", "--current", "nope"],
        env=env,
    )
    assert missing.exit_code == 1
    assert json.loads(missing.stderr)["error"]["code"] == "scan.not_found"

    bad_format = runner.invoke(
        app,
        [
            "--json",
            "report",
            "compare",
            "--baseline",
            "scan_base",
            "--current",
            "scan_curr",
            "--format",
            "html",
        ],
        env=env,
    )
    assert bad_format.exit_code == 2
    assert json.loads(bad_format.stderr)["error"]["code"] == "input.invalid"

    storage = _open_storage(tmp_path)
    try:
        reports = asyncio.run(storage.list_reports(workspace_id))
        assert any(item.format == "comparison-json" for item in reports)
        audit_actions = [record.action for record in AuditLog(_audit_path(tmp_path)).read()]
        assert "report.compared" in audit_actions
    finally:
        storage.close()


async def _seed_cleanup_workspace(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    storage = _open_storage(tmp_path)
    try:
        workspace = await storage.require_workspace("acme-lab")
        now = datetime.now(UTC)
        old = now - timedelta(days=60)
        recent = now - timedelta(days=5)
        for scan_id, started, finished in (
            ("scan_old", old, old),
            ("scan_recent", recent, recent),
        ):
            await storage.create_scan(
                ScanRecord(
                    id=scan_id,
                    workspace_id=workspace.id,
                    command="scan",
                    profile="safe",
                    target="example.com",
                    status=ScanStatus.RUNNING,
                    started_at=started - timedelta(seconds=10),
                    scope_digest=workspace.scope_digest,
                    authorization_ref=workspace.authorization_ref,
                )
            )
            await storage.finish_scan(scan_id, ScanStatus.COMPLETED, finished_at=finished)
        old_finding = Finding(
            module="old.module",
            type="old.finding",
            title="Old finding",
            description="old",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
        )
        recent_finding = Finding(
            module="recent.module",
            type="recent.finding",
            title="Recent finding",
            description="recent",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
        )
        await storage.persist_module_result(
            workspace_id=workspace.id,
            scan_id="scan_old",
            result=_module_result(
                module="old.module",
                finished_at=old,
                assets=(Asset.create(AssetKind.DOMAIN, "old.example.com"),),
                findings=(old_finding,),
            ),
        )
        await storage.persist_module_result(
            workspace_id=workspace.id,
            scan_id="scan_recent",
            result=_module_result(
                module="recent.module",
                finished_at=recent,
                assets=(Asset.create(AssetKind.DOMAIN, "new.example.com"),),
                findings=(recent_finding,),
            ),
        )
        reports_dir = _workspace_path(tmp_path) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        inside_file = reports_dir / "old.json"
        inside_file.write_text("{}", encoding="utf-8")
        recent_file = reports_dir / "recent.md"
        recent_file.write_text("# recent\n", encoding="utf-8")
        outside_file = tmp_path / "outside.json"
        outside_file.write_text("{}", encoding="utf-8")
        for report in (
            ReportRecord(
                id="rep_old_inside",
                workspace_id=workspace.id,
                scan_id="scan_old",
                format="json",
                path=str(inside_file),
                created_at=old,
            ),
            ReportRecord(
                id="rep_old_outside",
                workspace_id=workspace.id,
                scan_id="scan_old",
                format="json",
                path=str(outside_file),
                created_at=old,
            ),
            ReportRecord(
                id="rep_recent",
                workspace_id=workspace.id,
                scan_id="scan_recent",
                format="markdown",
                path=str(recent_file),
                created_at=recent,
            ),
        ):
            await storage.create_report(report)
        return inside_file, outside_file, recent_file, workspace.id
    finally:
        storage.close()


def test_workspace_cleanup_requires_confirmation_and_stays_in_reports_dir(
    tmp_path: Path,
) -> None:
    env = _create_workspace(tmp_path)
    inside_file, outside_file, recent_file, workspace_id = asyncio.run(
        _seed_cleanup_workspace(tmp_path)
    )

    preview = runner.invoke(
        app,
        ["--json", "workspace", "cleanup", "--older-than-days", "30"],
        env=env,
    )
    assert preview.exit_code == 0, preview.output
    preview_payload = json.loads(preview.stdout)["cleanup"]
    assert preview_payload["dry_run"] is True
    assert preview_payload["scans"] == 1
    assert preview_payload["assets"] == 1
    assert preview_payload["findings"] == 1
    assert preview_payload["reports"] == 2
    assert preview_payload["removed_files"] == []
    assert set(preview_payload["report_paths"]) == {str(inside_file), str(outside_file)}
    assert inside_file.exists()
    assert outside_file.exists()

    applied = runner.invoke(
        app,
        [
            "--json",
            "workspace",
            "cleanup",
            "--older-than-days",
            "30",
            "--confirm",
            "--vacuum",
        ],
        env=env,
    )
    assert applied.exit_code == 0, applied.output
    applied_payload = json.loads(applied.stdout)["cleanup"]
    assert applied_payload["dry_run"] is False
    assert applied_payload["scans"] == 1
    assert applied_payload["assets"] == 1
    assert applied_payload["findings"] == 1
    assert applied_payload["reports"] == 2
    assert applied_payload["removed_files"] == [str(inside_file)]
    assert applied_payload["skipped_files"] == [str(outside_file)]
    assert applied_payload["vacuumed"] is True
    assert not inside_file.exists()
    assert outside_file.exists()
    assert recent_file.exists()

    storage = _open_storage(tmp_path)
    try:
        scans = asyncio.run(storage.list_scans(workspace_id))
        assert [scan.id for scan in scans] == ["scan_recent"]
        assets = asyncio.run(storage.list_assets(workspace_id))
        assert [asset.normalized for asset in assets] == ["new.example.com"]
        findings = asyncio.run(storage.list_findings(workspace_id))
        assert [record.finding.title for record in findings] == ["Recent finding"]
        reports = asyncio.run(storage.list_reports(workspace_id))
        assert [report.id for report in reports] == ["rep_recent"]
    finally:
        storage.close()

    actions = [record.action for record in AuditLog(_audit_path(tmp_path)).read()]
    assert actions.count("workspace.cleanup") == 2

    text_preview = runner.invoke(
        app,
        ["workspace", "cleanup", "--older-than-days", "30"],
        env=env,
    )
    assert text_preview.exit_code == 0
    assert "preview only; re-run with --confirm to delete" in text_preview.stdout


def test_workspace_cleanup_uses_config_retention_and_validates(tmp_path: Path) -> None:
    env = _create_workspace(tmp_path)
    missing_days = runner.invoke(app, ["--json", "workspace", "cleanup"], env=env)
    assert missing_days.exit_code == 2
    assert json.loads(missing_days.stderr)["error"]["code"] == "input.invalid"

    invalid_days = runner.invoke(
        app,
        ["--json", "workspace", "cleanup", "--older-than-days", "0"],
        env=env,
    )
    assert invalid_days.exit_code == 2
    assert json.loads(invalid_days.stderr)["error"]["code"] == "input.invalid"

    configured_env = {**env, "RECONFORGE_STORAGE_RETENTION_DAYS": "30"}
    configured = runner.invoke(
        app,
        ["--json", "workspace", "cleanup", "--confirm"],
        env=configured_env,
    )
    assert configured.exit_code == 0, configured.output
    payload = json.loads(configured.stdout)["cleanup"]
    assert payload["older_than_days"] == 30
    assert payload["dry_run"] is False
