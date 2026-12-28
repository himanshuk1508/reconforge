"""Versioned JSON report renderer."""

from __future__ import annotations

import json

from reconforge.reporting.document import ReportDocument


def render_json(document: ReportDocument) -> str:
    """Render the canonical machine-readable report with stable key ordering."""

    return json.dumps(document.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
