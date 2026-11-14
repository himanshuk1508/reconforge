"""Security header analysis over responses collected by `active.http`.

The module is network-free: it consumes the scoped URL assets that `active.http`
emitted and inspects the curated response headers stored with them. It reports
missing baseline headers, weak values, and version-disclosing headers without
contacting the target again.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import build_result, require_target, url_asset
from reconforge.scope.models import ip_literal

# Baseline header -> the response condition that makes it applicable.
# `https` requires a TLS response, `html` requires an HTML content type.
_BASELINE: tuple[tuple[str, str | None], ...] = (
    ("strict-transport-security", "https"),
    ("content-security-policy", "html"),
    ("x-content-type-options", None),
    ("x-frame-options", None),
    ("referrer-policy", None),
    ("permissions-policy", None),
)
_BASELINE_HEADERS = frozenset(header for header, _ in _BASELINE)
_DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_MAX_HEADERS = 32
_MAX_HEADER_CHARS = 256


@dataclass(frozen=True, slots=True)
class HeaderAnalysisConfig:
    """Bounds and policy toggles for header analysis."""

    max_urls: int = 100
    check_csp: bool = True
    check_hsts: bool = True
    flag_inline_csp: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_urls <= 1000:
            raise ValueError("max_urls must be between 1 and 1000")
        for name in ("check_csp", "check_hsts", "flag_inline_csp"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")


@dataclass(frozen=True, slots=True)
class _Record:
    url: str
    host: str
    scheme: str
    status_code: int | None
    content_type: str | None
    headers: dict[str, str]


@dataclass(frozen=True, slots=True)
class _Analysis:
    record: _Record
    missing: tuple[str, ...]
    weak: tuple[str, ...]
    disclosures: tuple[str, ...]


class ActiveHeadersModule(BaseModule[HeaderAnalysisConfig]):
    name = "Active security header analysis"
    slug = "active.headers"
    description = "Analyse response security headers collected by active.http."
    category = ModuleCategory.ACTIVE
    config_type = HeaderAnalysisConfig
    requires_network = False
    requires_authorization = True
    dependencies = ("active.http",)

    async def run(self, ctx: ExecutionContext, config: HeaderAnalysisConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        records, considered, url_assets = _collected(ctx, target, config.max_urls)
        if not url_assets:
            return _skipped(
                target,
                started_at,
                "no in-scope URL assets were available; run active.http first",
            )
        if not records:
            return _skipped(
                target,
                started_at,
                "URL assets did not include response headers; run active.http first",
            )

        analyses = [_analyse(record, config) for record in records]
        assets: dict[str, Asset] = {}
        for analysis in analyses:
            asset = _enriched_url(ctx, analysis)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        missing_by_header: dict[str, list[_Record]] = {}
        weak_by_header: dict[str, list[_Record]] = {}
        disclosing: list[_Analysis] = []
        for analysis in analyses:
            for header in analysis.missing:
                missing_by_header.setdefault(header, []).append(analysis.record)
            for header in analysis.weak:
                weak_by_header.setdefault(header, []).append(analysis.record)
            if analysis.disclosures:
                disclosing.append(analysis)

        findings: list[Finding] = [_summary_finding(target, analyses)]
        for header in sorted(missing_by_header):
            findings.append(_missing_finding(target, header, missing_by_header[header]))
        for header in sorted(weak_by_header):
            findings.append(_weak_finding(target, header, weak_by_header[header]))
        if disclosing:
            findings.append(_disclosure_finding(target, disclosing))

        missing_total = sum(len(analysis.missing) for analysis in analyses)
        weak_total = sum(len(analysis.weak) for analysis in analyses)
        notes: list[str] = []
        if not missing_total and not weak_total:
            notes.append("no baseline header gaps were found in the collected responses")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=[],
            metrics={
                "urls_considered": len(considered),
                "analysed": len(analyses),
                "with_disclosures": len(disclosing),
                "missing": missing_total,
                "weak": weak_total,
                "errors": 0,
            },
            notes=tuple(notes),
        )


def _skipped(target: str, started_at: datetime, note: str) -> ModuleResult:
    return ModuleResult.skipped(
        module="active.headers",
        category=ModuleCategory.ACTIVE,
        target=target,
        started_at=started_at,
        note=note,
    )


def _collected(
    ctx: ExecutionContext,
    target: str,
    max_urls: int,
) -> tuple[list[_Record], list[str], int]:
    """Return analysed records, considered URLs, and the in-tree URL count.

    Only URL assets that actually carry stored response headers count toward
    ``max_urls``. Other URL assets (for example from `subdomain.alive`) stay
    visible through the returned count but cannot crowd out the header input.
    """

    ip_target = ip_literal(target) is not None
    records: list[_Record] = []
    considered: list[str] = []
    url_assets = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.URL or not asset.in_scope:
            continue
        parsed = urlsplit(asset.normalized)
        host = (parsed.hostname or "").casefold()
        if not host:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        url_assets += 1
        if len(considered) >= max_urls:
            continue
        headers = _headers(asset.attributes.get("headers"))
        if headers is None:
            continue
        considered.append(asset.normalized)
        status = asset.attributes.get("status_code")
        content_type = asset.attributes.get("content_type")
        records.append(
            _Record(
                url=asset.normalized,
                host=host,
                scheme=parsed.scheme,
                status_code=status if isinstance(status, int) else None,
                content_type=content_type if isinstance(content_type, str) else None,
                headers=headers,
            )
        )
    return records, considered, url_assets


def _headers(value: object) -> dict[str, str] | None:
    if not isinstance(value, Mapping) or not value:
        return None
    selected: dict[str, str] = {}
    for index, (name, header_value) in enumerate(value.items()):
        if index >= _MAX_HEADERS:
            break
        if not isinstance(name, str) or not isinstance(header_value, str):
            continue
        collapsed = " ".join(header_value.split())
        if collapsed:
            selected[name.casefold()] = collapsed[:_MAX_HEADER_CHARS]
    return selected or None


def _analyse(record: _Record, config: HeaderAnalysisConfig) -> _Analysis:
    content_type = (record.content_type or "").casefold()
    applicable: list[str] = []
    for header, condition in _BASELINE:
        if condition == "https" and (not config.check_hsts or record.scheme != "https"):
            continue
        if condition == "html" and (not config.check_csp or "html" not in content_type):
            continue
        applicable.append(header)

    missing = tuple(header for header in applicable if header not in record.headers)

    weak: list[str] = []
    nosniff = record.headers.get("x-content-type-options")
    if nosniff is not None and nosniff.casefold() != "nosniff":
        weak.append("x-content-type-options")
    frame = record.headers.get("x-frame-options")
    if frame is not None and frame.strip().upper() not in {"DENY", "SAMEORIGIN"}:
        weak.append("x-frame-options")
    hsts = record.headers.get("strict-transport-security")
    if hsts is not None and _hsts_max_age(hsts) in {None, 0}:
        weak.append("strict-transport-security")
    csp = record.headers.get("content-security-policy")
    if config.flag_inline_csp and csp is not None and "'unsafe-inline'" in csp.casefold():
        weak.append("content-security-policy")
    referrer = record.headers.get("referrer-policy")
    if referrer is not None and "unsafe-url" in referrer.casefold():
        weak.append("referrer-policy")

    disclosures = tuple(header for header in _DISCLOSURE_HEADERS if header in record.headers)
    return _Analysis(
        record=record,
        missing=missing,
        weak=tuple(dict.fromkeys(weak)),
        disclosures=disclosures,
    )


def _hsts_max_age(value: str) -> int | None:
    match = _HSTS_MAX_AGE_RE.search(value)
    if match is None:
        return None
    return int(match.group(1))


def _enriched_url(ctx: ExecutionContext, analysis: _Analysis) -> Asset | None:
    record = analysis.record
    attributes: dict[str, object] = {
        "source": "active.headers",
        "host": record.host,
        "scheme": record.scheme,
        "security_headers": {
            header: record.headers[header]
            for header in sorted(_BASELINE_HEADERS)
            if header in record.headers
        },
        "missing_security_headers": list(analysis.missing),
        "weak_security_headers": list(analysis.weak),
        "disclosures": list(analysis.disclosures),
    }
    if record.status_code is not None:
        attributes["status_code"] = record.status_code
    if record.content_type:
        attributes["content_type"] = record.content_type
    return url_asset(ctx, record.url, attributes=attributes)


def _summary_finding(target: str, analyses: list[_Analysis]) -> Finding:
    return Finding(
        module="active.headers",
        type="active.headers",
        title="Security headers analysed",
        description=(
            f"{len(analyses)} collected HTTP response(s) were checked for baseline "
            "security headers, weak values, and version disclosure."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "responses": len(analyses),
            "missing": sum(len(analysis.missing) for analysis in analyses),
            "weak": sum(len(analysis.weak) for analysis in analyses),
            "sample": [
                {
                    "url": analysis.record.url,
                    "missing": list(analysis.missing),
                    "weak": list(analysis.weak),
                }
                for analysis in analyses[:50]
            ],
        },
        tags=("active", "http", "headers"),
    )


def _missing_finding(target: str, header: str, records: list[_Record]) -> Finding:
    return Finding(
        module="active.headers",
        type="active.headers.missing",
        title=f"Missing security header: {header}",
        description=f"{len(records)} response(s) did not include the {header} header.",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "header": header,
            "responses": len(records),
            "sample": [record.url for record in records[:50]],
        },
        tags=("active", "http", "headers", "missing"),
    )


def _weak_finding(target: str, header: str, records: list[_Record]) -> Finding:
    return Finding(
        module="active.headers",
        type="active.headers.weak",
        title=f"Weak security header value: {header}",
        description=(
            f"{len(records)} response(s) set {header} to a value that weakens the "
            "intended protection."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "header": header,
            "responses": len(records),
            "sample": [
                {"url": record.url, "value": record.headers.get(header)} for record in records[:50]
            ],
        },
        tags=("active", "http", "headers", "weak"),
    )


def _disclosure_finding(target: str, analyses: list[_Analysis]) -> Finding:
    headers = sorted({header for analysis in analyses for header in analysis.disclosures})
    return Finding(
        module="active.headers",
        type="active.headers.disclosure",
        title="Version information disclosed in response headers",
        description=(
            "One or more responses disclosed server software or framework version "
            "information through headers."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "headers": headers,
            "responses": len(analyses),
            "sample": [
                {
                    "url": analysis.record.url,
                    "values": {
                        header: analysis.record.headers.get(header)
                        for header in analysis.disclosures
                    },
                }
                for analysis in analyses[:50]
            ],
        },
        tags=("active", "http", "headers", "disclosure"),
    )


__all__ = ["ActiveHeadersModule", "HeaderAnalysisConfig"]
