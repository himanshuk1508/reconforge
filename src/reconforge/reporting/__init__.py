"""Versioned report building, rendering, comparison, and atomic output."""

from __future__ import annotations

from reconforge.core.errors import ValidationError
from reconforge.reporting.builder import ReportBuilder
from reconforge.reporting.comparison import (
    ComparisonDocument,
    ScanComparator,
    render_comparison_json,
    render_comparison_markdown,
)
from reconforge.reporting.csv_export import render_csv
from reconforge.reporting.document import SCHEMA_VERSION, ReportDocument
from reconforge.reporting.html_report import render_html
from reconforge.reporting.json_report import render_json
from reconforge.reporting.markdown_report import render_markdown
from reconforge.reporting.output import write_atomic
from reconforge.reporting.redact import redact_report_text, redact_value

REPORT_FORMATS: tuple[str, ...] = ("json", "markdown", "html", "csv")
COMPARISON_FORMATS: tuple[str, ...] = ("json", "markdown")


def normalize_report_format(value: str) -> str:
    """Return a canonical report format name or raise ``ValidationError``."""

    normalized = value.strip().casefold()
    if normalized == "md":
        normalized = "markdown"
    if normalized not in REPORT_FORMATS:
        raise ValidationError(
            f"unsupported report format: {value!r}",
            detail=f"choose one of: {', '.join(REPORT_FORMATS)}",
        )
    return normalized


def normalize_comparison_format(value: str) -> str:
    """Return a canonical comparison format name or raise ``ValidationError``."""

    normalized = value.strip().casefold()
    if normalized == "md":
        normalized = "markdown"
    if normalized not in COMPARISON_FORMATS:
        raise ValidationError(
            f"unsupported comparison format: {value!r}",
            detail=f"choose one of: {', '.join(COMPARISON_FORMATS)}",
        )
    return normalized


def render_report(document: ReportDocument, output_format: str) -> str:
    """Render ``document`` in one of the supported report formats."""

    normalized = normalize_report_format(output_format)
    if normalized == "json":
        return render_json(document)
    if normalized == "markdown":
        return render_markdown(document)
    if normalized == "html":
        return render_html(document)
    return render_csv(document)


def render_comparison(document: ComparisonDocument, output_format: str) -> str:
    """Render a scan comparison as JSON or Markdown."""

    normalized = normalize_comparison_format(output_format)
    if normalized == "json":
        return render_comparison_json(document)
    return render_comparison_markdown(document)


__all__ = [
    "COMPARISON_FORMATS",
    "REPORT_FORMATS",
    "SCHEMA_VERSION",
    "ComparisonDocument",
    "ReportBuilder",
    "ReportDocument",
    "ScanComparator",
    "normalize_comparison_format",
    "normalize_report_format",
    "redact_report_text",
    "redact_value",
    "render_comparison",
    "render_comparison_json",
    "render_comparison_markdown",
    "render_csv",
    "render_html",
    "render_json",
    "render_markdown",
    "render_report",
    "write_atomic",
]
