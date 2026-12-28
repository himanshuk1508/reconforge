"""Markdown report renderer with table escaping and no raw HTML."""

from __future__ import annotations

import html
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from reconforge.core.text import strip_control
from reconforge.core.time import to_iso
from reconforge.reporting.document import (
    SEVERITY_ORDER,
    FindingItem,
    ReportDocument,
)


def escape_markdown_text(value: str) -> str:
    """Collapse line breaks and escape HTML/bracket syntax in free text."""

    cleaned = strip_control(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    escaped = html.escape(cleaned, quote=True)
    return escaped.replace("[", "&#91;").replace("]", "&#93;")


def escape_markdown_cell(value: str) -> str:
    """Escape one Markdown table cell, including pipe delimiters."""

    return escape_markdown_text(value).replace("|", "\\|")


def _iso(value: datetime) -> str:
    return to_iso(value)


def _json_text(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _cell_items(values: Sequence[str], *, empty: str = "-") -> str:
    if not values:
        return empty
    return ", ".join(escape_markdown_cell(value) for value in values)


def render_markdown(document: ReportDocument) -> str:
    """Render a deterministic Markdown view of the report document."""

    data = document.to_dict()
    lines: list[str] = []

    lines.append(f"# ReconForge Report: {escape_markdown_text(document.workspace.name)}")
    lines.append("")
    lines.extend(
        _table(
            ("Field", "Value"),
            [
                ("Generated", escape_markdown_cell(data["generated_at"])),
                ("Schema version", escape_markdown_cell(str(data["schema_version"]))),
                ("Kind", escape_markdown_cell(str(data["kind"]))),
            ],
        )
    )
    lines.append("")

    lines.append("## Workspace")
    lines.append("")
    workspace = document.workspace
    lines.extend(
        _table(
            ("Field", "Value"),
            [
                ("Name", escape_markdown_cell(workspace.name)),
                ("Slug", escape_markdown_cell(workspace.slug)),
                ("ID", escape_markdown_cell(workspace.id)),
                ("Created", escape_markdown_cell(_iso(workspace.created_at))),
                ("Updated", escape_markdown_cell(_iso(workspace.updated_at))),
                (
                    "Authorization reference",
                    escape_markdown_cell(workspace.authorization_ref or "-"),
                ),
                ("Scope digest", escape_markdown_cell(workspace.scope_digest)),
            ],
        )
    )
    lines.append("")

    lines.append("## Authorization and Scope")
    lines.append("")
    authorization = document.authorization
    lines.append(f"> {escape_markdown_text(authorization.statement)}")
    lines.append("")
    lines.extend(
        _table(
            ("Field", "Value"),
            [
                ("Authorization reference", escape_markdown_cell(authorization.reference or "-")),
                ("Authorization confirmed", "yes" if authorization.confirmed else "no"),
                ("Scope digest", escape_markdown_cell(authorization.scope_digest)),
            ],
        )
    )
    lines.append("")
    allow_rows: list[tuple[str, str]] = []
    for rule in authorization.allow_domains:
        allow_rows.append(
            (
                "Allow domain",
                escape_markdown_cell(
                    f"{rule.domain} (subdomains: {'yes' if rule.include_subdomains else 'no'})"
                ),
            )
        )
    allow_rows.extend(
        ("Allow IP/network", escape_markdown_cell(value)) for value in authorization.allow_ips
    )
    allow_rows.append(
        (
            "Allow ports",
            escape_markdown_cell(
                ", ".join(authorization.allow_ports)
                if authorization.allow_ports is not None
                else "all"
            ),
        )
    )
    allow_rows.append(
        ("Allow schemes", escape_markdown_cell(", ".join(authorization.allow_schemes) or "-"))
    )
    allow_rows.append(
        ("Allow methods", escape_markdown_cell(", ".join(authorization.allow_methods) or "-"))
    )
    for rule in authorization.deny_domains:
        allow_rows.append(
            (
                "Deny domain",
                escape_markdown_cell(
                    f"{rule.domain} (subdomains: {'yes' if rule.include_subdomains else 'no'})"
                ),
            )
        )
    allow_rows.extend(
        ("Deny IP/network", escape_markdown_cell(value)) for value in authorization.deny_ips
    )
    lines.extend(_table(("Scope rule", "Value"), allow_rows))
    lines.append("")

    lines.append("## Scan")
    lines.append("")
    if document.scan is None:
        lines.append("No scan is recorded in this workspace.")
        lines.append("")
    else:
        scan = document.scan
        lines.extend(
            _table(
                ("Field", "Value"),
                [
                    ("ID", escape_markdown_cell(scan.id)),
                    ("Target", escape_markdown_cell(scan.target)),
                    ("Profile", escape_markdown_cell(scan.profile)),
                    ("Command", escape_markdown_cell(scan.command)),
                    ("Status", escape_markdown_cell(scan.status)),
                    ("Started", escape_markdown_cell(_iso(scan.started_at))),
                    (
                        "Finished",
                        escape_markdown_cell(_iso(scan.finished_at) if scan.finished_at else "-"),
                    ),
                    ("Scope digest", escape_markdown_cell(scan.scope_digest)),
                    (
                        "Authorization reference",
                        escape_markdown_cell(scan.authorization_ref or "-"),
                    ),
                    ("Tool version", escape_markdown_cell(scan.tool_version or "-")),
                ],
            )
        )
        lines.append("")
        if scan.modules:
            lines.append("### Modules")
            lines.append("")
            lines.extend(
                _table(
                    ("Module", "Category", "Status", "Started", "Finished", "Metrics", "Error"),
                    [
                        (
                            escape_markdown_cell(module.module),
                            escape_markdown_cell(module.category),
                            escape_markdown_cell(module.status),
                            escape_markdown_cell(_iso(module.started_at)),
                            escape_markdown_cell(
                                _iso(module.finished_at) if module.finished_at else "-"
                            ),
                            escape_markdown_cell(_json_text(dict(module.metrics))),
                            escape_markdown_cell(
                                _json_text(dict(module.error)) if module.error else "-"
                            ),
                        )
                        for module in scan.modules
                    ],
                )
            )
            lines.append("")

    lines.append("## Methodology")
    lines.append("")
    for index, step in enumerate(document.methodology, start=1):
        lines.append(
            f"{index}. **{escape_markdown_text(step.title)}.** "
            f"{escape_markdown_text(step.description)}"
        )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    summary = document.summary
    lines.extend(
        _table(
            ("Metric", "Count"),
            [
                ("Scans", str(summary.scans)),
                ("Assets", str(summary.assets)),
                ("Findings", str(summary.findings)),
            ],
        )
    )
    lines.append("")
    if summary.assets_by_kind:
        lines.append("### Assets by Kind")
        lines.append("")
        lines.extend(
            _table(
                ("Kind", "Count"),
                [
                    (escape_markdown_cell(kind), str(count))
                    for kind, count in summary.assets_by_kind.items()
                ],
            )
        )
        lines.append("")
    if summary.findings_by_severity:
        lines.append("### Findings by Severity")
        lines.append("")
        lines.extend(
            _table(
                ("Severity", "Count"),
                [
                    (escape_markdown_cell(severity), str(count))
                    for severity, count in summary.findings_by_severity.items()
                ],
            )
        )
        lines.append("")
    if summary.module_statuses:
        lines.append("### Module Outcomes")
        lines.append("")
        lines.extend(
            _table(
                ("Status", "Count"),
                [
                    (escape_markdown_cell(status), str(count))
                    for status, count in summary.module_statuses.items()
                ],
            )
        )
        lines.append("")

    lines.append("## Assets")
    lines.append("")
    assets = document.assets
    lines.append(f"Total stored assets: {assets.total}")
    lines.append("")
    lines.append(
        f"Assets included: {len(assets.items)} (truncated: {'yes' if assets.truncated else 'no'})"
    )
    lines.append("")
    if assets.items:
        lines.extend(
            _table(
                ("Kind", "Value", "In scope", "First seen", "Last seen", "Attributes"),
                [
                    (
                        escape_markdown_cell(item.kind),
                        escape_markdown_cell(item.value),
                        "yes" if item.in_scope else "no",
                        escape_markdown_cell(_iso(item.first_seen)),
                        escape_markdown_cell(_iso(item.last_seen)),
                        escape_markdown_cell(_json_text(dict(item.attributes))),
                    )
                    for item in assets.items
                ],
            )
        )
    else:
        lines.append("No assets are stored in this workspace.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    findings = document.findings
    lines.append(f"Total stored findings: {findings.total}")
    lines.append("")
    lines.append(
        f"Findings included: {len(findings.items)} "
        f"(truncated: {'yes' if findings.truncated else 'no'})"
    )
    lines.append("")
    if findings.counts_by_severity:
        lines.extend(
            _table(
                ("Severity", "Count"),
                [
                    (escape_markdown_cell(severity), str(count))
                    for severity, count in findings.counts_by_severity.items()
                ],
            )
        )
        lines.append("")
    if not findings.items:
        lines.append("No findings are stored in this workspace.")
        lines.append("")
    for severity in SEVERITY_ORDER:
        items = [item for item in findings.items if item.severity == severity]
        if not items:
            continue
        lines.append(f"### {severity.title()} ({len(items)})")
        lines.append("")
        for item in items:
            lines.extend(_render_finding(item))
            lines.append("")

    lines.append("## Limitations")
    lines.append("")
    for limitation in document.limitations.items:
        lines.append(f"- {escape_markdown_text(limitation)}")
    lines.append("")

    lines.append("## Tool Versions")
    lines.append("")
    lines.extend(
        _table(
            ("Tool", "Version"),
            [
                (escape_markdown_cell(item.name), escape_markdown_cell(item.version))
                for item in document.tool_versions.items
            ],
        )
    )
    lines.append("")

    lines.append("## Appendix")
    lines.append("")
    appendix = document.appendix
    lines.extend(
        _table(
            ("Field", "Value"),
            [
                ("Redaction applied", "yes" if appendix.redaction_applied else "no"),
                ("Max assets", str(appendix.max_assets)),
                ("Max findings", str(appendix.max_findings)),
                ("Truncated assets", "yes" if appendix.truncated_assets else "no"),
                ("Truncated findings", "yes" if appendix.truncated_findings else "no"),
            ],
        )
    )
    lines.append("")
    for note in appendix.notes:
        lines.append(f"- {escape_markdown_text(note)}")
    lines.append("")
    return "\n".join(lines)


def _render_finding(item: FindingItem) -> list[str]:
    lines = [f"#### {escape_markdown_text(item.title)}", ""]
    lines.extend(
        _table(
            ("Field", "Value"),
            [
                ("Severity", escape_markdown_cell(item.severity)),
                ("Confidence", escape_markdown_cell(item.confidence)),
                ("Module", escape_markdown_cell(item.module)),
                ("Type", escape_markdown_cell(item.type)),
                ("Asset", escape_markdown_cell(item.asset_key or "-")),
                ("First seen", escape_markdown_cell(_iso(item.first_seen))),
                ("Last seen", escape_markdown_cell(_iso(item.last_seen))),
                ("Tags", _cell_items(item.tags)),
                ("References", _cell_items(item.references)),
            ],
        )
    )
    lines.append("")
    lines.append(escape_markdown_text(item.description))
    lines.append("")
    lines.append(f"Evidence: `{escape_markdown_cell(_json_text(dict(item.evidence)))}`")
    return lines
