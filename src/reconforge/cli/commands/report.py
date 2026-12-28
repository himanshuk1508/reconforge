"""``reconforge report`` - generate reports and compare scans."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

import typer
from rich.markup import escape

from reconforge.cli.render import console, print_error, print_json
from reconforge.cli.state import CliOptions, options_from, run_async, workspace_service
from reconforge.core.errors import ReconForgeError, ReportError
from reconforge.core.ids import new_id
from reconforge.core.time import utc_now
from reconforge.reporting import (
    ComparisonDocument,
    ReportBuilder,
    ReportDocument,
    ScanComparator,
    normalize_comparison_format,
    normalize_report_format,
    render_comparison,
    render_report,
    write_atomic,
)
from reconforge.storage import ReportRecord

report_app = typer.Typer(
    help="Generate reports and compare scans.",
    no_args_is_help=True,
)

_EXTENSIONS = {
    "json": "json",
    "markdown": "md",
    "html": "html",
    "csv": "csv",
}


def _fail(exc: ReconForgeError, *, json_output: bool) -> typer.Exit:
    print_error(exc, json_output=json_output)
    return typer.Exit(exc.exit_code)


@dataclass(frozen=True, slots=True)
class _GeneratedReport:
    document: ReportDocument
    rendered: str
    record: ReportRecord | None
    target: str | None


@dataclass(frozen=True, slots=True)
class _ComparisonResult:
    document: ComparisonDocument
    rendered: str
    record: ReportRecord | None
    target: str | None


def _require_record(record: ReportRecord | None) -> ReportRecord:
    if record is None:  # pragma: no cover - stream results return before this check
        raise ReportError("report output was not recorded")
    return record


def _default_report_target(
    workspace_path: Path,
    document: ReportDocument,
    workspace_slug: str,
    output_format: str,
) -> Path:
    scan_part = document.scan.id if document.scan is not None else workspace_slug
    safe_scan = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in scan_part)
    stamp = document.generated_at.strftime("%Y%m%dT%H%M%SZ")
    filename = f"report-{safe_scan}-{stamp}.{_EXTENSIONS[output_format]}"
    return workspace_path / "reports" / filename


@report_app.command("generate")
def generate(
    ctx: typer.Context,
    slug: str | None = typer.Argument(
        None,
        help="Workspace slug; defaults to the selected workspace.",
    ),
    output_format: str | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Report format: json, markdown (md), html, or csv.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file; defaults to <workspace>/reports/. Use '-' for stdout.",
    ),
    scan_id: str | None = typer.Option(
        None,
        "--scan",
        help="Scan id to headline the report; defaults to the latest scan.",
    ),
    max_assets: int = typer.Option(
        10_000,
        "--max-assets",
        min=1,
        help="Maximum number of assets included in the report.",
    ),
    max_findings: int = typer.Option(
        5_000,
        "--max-findings",
        min=1,
        help="Maximum number of findings included in the report.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite an existing output file.",
    ),
) -> None:
    """Build a redacted report for a workspace and write it atomically."""

    options: CliOptions = options_from(ctx)
    stream = output is not None and str(output) == "-"
    selected_format = (
        output_format
        if output_format is not None
        else ("json" if options.json_output else "markdown")
    )
    resolved_output = output.expanduser().resolve() if output is not None else None

    try:
        normalized_format = normalize_report_format(selected_format)
        options.load()
        with workspace_service(options) as service:
            workspace = run_async(service.open(slug))

            async def execute() -> _GeneratedReport:
                builder = ReportBuilder(
                    service.storage,
                    max_assets=max_assets,
                    max_findings=max_findings,
                )
                document = await builder.build(
                    workspace.record,
                    workspace.scope,
                    scan_id=scan_id,
                )
                rendered = render_report(document, normalized_format)
                linked_scan_id = document.scan.id if document.scan is not None else None
                if stream:
                    await service.storage.record_audit(
                        "report.generated",
                        workspace_id=workspace.id,
                        scan_id=linked_scan_id,
                        target="stdout",
                        detail={
                            "format": normalized_format,
                            "streamed": True,
                            "assets": document.assets.total,
                            "findings": document.findings.total,
                            "truncated_assets": document.assets.truncated,
                            "truncated_findings": document.findings.truncated,
                        },
                    )
                    return _GeneratedReport(
                        document=document,
                        rendered=rendered,
                        record=None,
                        target=None,
                    )

                raw_target = (
                    _default_report_target(
                        workspace.path, document, workspace.slug, normalized_format
                    )
                    if resolved_output is None
                    else resolved_output
                )
                target = await asyncio.to_thread(Path.resolve, raw_target)
                await asyncio.to_thread(write_atomic, target, rendered, force=force)
                record = ReportRecord(
                    id=new_id("rep"),
                    workspace_id=workspace.id,
                    scan_id=linked_scan_id,
                    format=normalized_format,
                    path=str(target),
                    created_at=utc_now(),
                )
                await service.storage.create_report(record)
                await service.storage.record_audit(
                    "report.generated",
                    workspace_id=workspace.id,
                    scan_id=linked_scan_id,
                    target=str(target),
                    detail={
                        "report_id": record.id,
                        "format": normalized_format,
                        "streamed": False,
                        "bytes": len(rendered.encode("utf-8")),
                        "assets": document.assets.total,
                        "findings": document.findings.total,
                        "truncated_assets": document.assets.truncated,
                        "truncated_findings": document.findings.truncated,
                    },
                )
                return _GeneratedReport(
                    document=document,
                    rendered=rendered,
                    record=record,
                    target=str(target),
                )

            result = run_async(execute())
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if stream:
        typer.echo(result.rendered, nl=False)
        return
    record = _require_record(result.record)
    if options.json_output:
        print_json(
            {
                "ok": True,
                "report": record.to_dict(),
                "scan_id": result.document.scan.id if result.document.scan else None,
                "truncated": {
                    "assets": result.document.assets.truncated,
                    "findings": result.document.findings.truncated,
                },
            }
        )
        return
    console.print(
        f"[green]wrote {escape(normalized_format)} report[/green] {escape(str(result.target))}"
    )
    console.print(
        f"assets: {result.document.assets.total} "
        f"(included {len(result.document.assets.items)}) | "
        f"findings: {result.document.findings.total} "
        f"(included {len(result.document.findings.items)})"
    )


@report_app.command("compare")
def compare(
    ctx: typer.Context,
    slug: str | None = typer.Argument(
        None,
        help="Workspace slug; defaults to the selected workspace.",
    ),
    baseline: str = typer.Option(
        ...,
        "--baseline",
        help="Older scan id to use as the baseline.",
    ),
    current: str = typer.Option(
        ...,
        "--current",
        help="Newer scan id to compare against the baseline.",
    ),
    output_format: str | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Comparison format: json or markdown (md).",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file. Omit or pass '-' to print the comparison to stdout.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite an existing output file.",
    ),
) -> None:
    """Compare two scans in a workspace and stream or write the delta."""

    options: CliOptions = options_from(ctx)
    stream = output is None or str(output) == "-"
    selected_format = (
        output_format
        if output_format is not None
        else ("json" if options.json_output else "markdown")
    )
    resolved_output = output.expanduser().resolve() if output is not None else None

    try:
        normalized_format = normalize_comparison_format(selected_format)
        options.load()
        with workspace_service(options) as service:
            workspace = run_async(service.open(slug))

            async def execute() -> _ComparisonResult:
                comparator = ScanComparator(service.storage)
                document = await comparator.compare(
                    workspace.record,
                    baseline_id=baseline,
                    current_id=current,
                )
                rendered = render_comparison(document, normalized_format)
                if stream:
                    await service.storage.record_audit(
                        "report.compared",
                        workspace_id=workspace.id,
                        scan_id=current,
                        target="stdout",
                        detail={
                            "baseline_scan_id": baseline,
                            "current_scan_id": current,
                            "format": normalized_format,
                            "streamed": True,
                            "new_assets": document.summary.new_assets,
                            "resolved_assets": document.summary.resolved_assets,
                            "new_findings": document.summary.new_findings,
                            "resolved_findings": document.summary.resolved_findings,
                        },
                    )
                    return _ComparisonResult(
                        document=document,
                        rendered=rendered,
                        record=None,
                        target=None,
                    )

                if resolved_output is None:  # pragma: no cover - stream path returned
                    raise ReportError("comparison output path is missing")
                target = await asyncio.to_thread(Path.resolve, resolved_output)
                await asyncio.to_thread(write_atomic, target, rendered, force=force)
                record = ReportRecord(
                    id=new_id("rep"),
                    workspace_id=workspace.id,
                    scan_id=None,
                    format=f"comparison-{normalized_format}",
                    path=str(target),
                    created_at=utc_now(),
                )
                await service.storage.create_report(record)
                await service.storage.record_audit(
                    "report.compared",
                    workspace_id=workspace.id,
                    scan_id=current,
                    target=str(target),
                    detail={
                        "report_id": record.id,
                        "baseline_scan_id": baseline,
                        "current_scan_id": current,
                        "format": normalized_format,
                        "streamed": False,
                        "bytes": len(rendered.encode("utf-8")),
                        "new_assets": document.summary.new_assets,
                        "resolved_assets": document.summary.resolved_assets,
                        "new_findings": document.summary.new_findings,
                        "resolved_findings": document.summary.resolved_findings,
                    },
                )
                return _ComparisonResult(
                    document=document,
                    rendered=rendered,
                    record=record,
                    target=str(target),
                )

            result = run_async(execute())
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if stream:
        typer.echo(result.rendered, nl=False)
        return
    record = _require_record(result.record)
    if options.json_output:
        print_json(
            {
                "ok": True,
                "report": record.to_dict(),
                "summary": result.document.summary.to_dict(),
            }
        )
        return
    console.print(
        f"[green]wrote {escape(normalized_format)} comparison[/green] {escape(str(result.target))}"
    )
    console.print(
        f"assets: +{result.document.summary.new_assets} "
        f"-{result.document.summary.resolved_assets} | "
        f"findings: +{result.document.summary.new_findings} "
        f"-{result.document.summary.resolved_findings}"
    )


def register(app: typer.Typer) -> None:
    app.add_typer(
        report_app,
        name="report",
        help="Generate reports and compare scans.",
    )


__all__ = ["compare", "generate", "register", "report_app"]
