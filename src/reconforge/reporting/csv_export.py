"""CSV export renderer with a formula-injection guard."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from reconforge.core.time import to_iso
from reconforge.reporting.document import SEVERITY_ORDER, ReportDocument

CSV_COLUMNS: tuple[str, ...] = (
    "record_type",
    "kind",
    "value",
    "severity",
    "confidence",
    "module",
    "in_scope",
    "title",
    "description",
    "first_seen",
    "last_seen",
    "tags",
    "references",
    "evidence",
    "attributes",
)

_FORMULA_PREFIXES = frozenset("=+-@\t\r\n")


def guard_formula(value: str) -> str:
    """Prefix cells that a spreadsheet could evaluate as a formula.

    The check covers leading whitespace/control characters as well as the
    documented ``=``, ``+``, ``-``, and ``@`` prefixes.
    """

    stripped = value.lstrip(" \t\r\n")
    if value[:1] in _FORMULA_PREFIXES or (stripped and stripped[0] in _FORMULA_PREFIXES):
        return "'" + value
    return value


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return guard_formula(text)


def _json_text(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _finding_key(item: Any) -> tuple[int, str, str]:
    severity = str(item.severity)
    rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (rank, str(item.title).casefold(), str(item.title))


def render_csv(document: ReportDocument, *, bom: bool = False) -> str:
    """Render one row per asset and finding with neutralized formula cells."""

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)

    for item in sorted(document.assets.items, key=lambda value: (value.kind, value.normalized)):
        writer.writerow(
            [
                _cell(value)
                for value in (
                    "asset",
                    item.kind,
                    item.value,
                    "",
                    "",
                    "",
                    "true" if item.in_scope else "false",
                    "",
                    "",
                    to_iso(item.first_seen),
                    to_iso(item.last_seen),
                    "",
                    "",
                    "",
                    _json_text(dict(item.attributes)),
                )
            ]
        )

    for finding in sorted(document.findings.items, key=_finding_key):
        writer.writerow(
            [
                _cell(value)
                for value in (
                    "finding",
                    finding.type,
                    finding.asset_key or "",
                    finding.severity,
                    finding.confidence,
                    finding.module,
                    "",
                    finding.title,
                    finding.description,
                    to_iso(finding.first_seen),
                    to_iso(finding.last_seen),
                    "; ".join(finding.tags),
                    "; ".join(finding.references),
                    _json_text(dict(finding.evidence)),
                    "",
                )
            ]
        )

    rendered = buffer.getvalue()
    return f"\ufeff{rendered}" if bom else rendered
