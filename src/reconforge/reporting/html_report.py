"""Self-contained HTML report renderer using autoescaped Jinja2 templates."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from reconforge.reporting.document import SEVERITY_ORDER, ReportDocument

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_ENVIRONMENT = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    autoescape=True,
    trim_blocks=True,
    lstrip_blocks=True,
    undefined=StrictUndefined,
)


def _json_block(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)


def render_html(document: ReportDocument) -> str:
    """Render the report as a self-contained HTML document with a CSP meta tag."""

    report = document.to_dict()
    for asset in report["assets"]["items"]:
        asset["attributes_json"] = _json_block(asset["attributes"])

    severity_groups: list[dict[str, Any]] = []
    for severity in SEVERITY_ORDER:
        items = [dict(item) for item in report["findings"]["items"] if item["severity"] == severity]
        for item in items:
            item["evidence_json"] = _json_block(item["evidence"])
        if items:
            severity_groups.append({"severity": severity, "items": items})

    template = _ENVIRONMENT.get_template("report.html.j2")
    return template.render(report=report, severity_groups=severity_groups)
