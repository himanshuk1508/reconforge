"""Consolidated configuration analysis over data collected earlier in a scan.

The module is network-free. It reads the response headers that ``active.headers``
stored, the TLS metadata that ``active.tls`` attached to service assets, and the
URLs that the fuzz modules confirmed, then turns them into a single set of
configuration findings: missing or weak security headers, weak or expired TLS,
and exposed sensitive files.

Nothing here re-contacts the target or guesses at exploitability. Findings are
observations about configuration, not proof of compromise.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import build_result, require_target

# File names and suffixes that are commonly left behind by deployments. The
# list is intentionally narrow: a match is a configuration observation, not a
# claim that the file contains secrets.
_EXPOSED_FILE_PATTERNS: tuple[tuple[str, str, Severity], ...] = (
    (r"(?:^|/)\.env(?:\.[\w.-]+)?$", "Environment file", Severity.MEDIUM),
    (r"(?:^|/)\.git/(?:config|HEAD|index)$", "Exposed Git metadata", Severity.MEDIUM),
    (r"(?:^|/)\.svn/(?:entries|wc\.db)$", "Exposed Subversion metadata", Severity.LOW),
    (r"(?:^|/)\.hg/(?:hgrc|store)$", "Exposed Mercurial metadata", Severity.LOW),
    (r"(?:^|/)(?:web|app)\.config$", "Exposed application configuration", Severity.MEDIUM),
    (r"(?:^|/)\.htaccess$", "Exposed Apache configuration", Severity.LOW),
    (r"(?:^|/)phpinfo\.php$", "PHP information page", Severity.MEDIUM),
    (r"(?:^|/)server-status$", "Apache server-status page", Severity.MEDIUM),
    (r"(?:^|/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$", "Exposed private key file", Severity.HIGH),
    (
        r"(?:^|/)(?:credentials|secrets)\.(?:json|ya?ml|txt|ini)$",
        "Exposed credential file",
        Severity.HIGH,
    ),
    (
        r"(?:^|/)(?:backup|dump|database)\.(?:sql|sqlite|db|tar|gz|zip|7z|bak)$",
        "Exposed backup archive",
        Severity.MEDIUM,
    ),
    (r"(?:^|/)[^/]+\.(?:bak|old|orig|save|swp)$", "Editor or backup file", Severity.LOW),
)
_COMPILED_PATTERNS = tuple(
    (re.compile(pattern), label, severity) for pattern, label, severity in _EXPOSED_FILE_PATTERNS
)
_FUZZ_SOURCES = frozenset(
    {
        "fuzz.discovery",
        "fuzz.backups",
        "fuzz.js",
        "fuzz.api",
        "fuzz.recursive",
    }
)
_MAX_URLS = 500


@dataclass(frozen=True, slots=True)
class ConfigAnalysisConfig:
    """Bounds and toggles for the configuration analysis."""

    max_urls: int = _MAX_URLS
    check_headers: bool = True
    check_tls: bool = True
    check_exposed_files: bool = True
    max_findings_per_category: int = 50

    def __post_init__(self) -> None:
        if not 1 <= self.max_urls <= 5000:
            raise ValueError("max_urls must be between 1 and 5000")
        if not 1 <= self.max_findings_per_category <= 500:
            raise ValueError("max_findings_per_category must be between 1 and 500")
        for name in ("check_headers", "check_tls", "check_exposed_files"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")


@dataclass(frozen=True, slots=True)
class _HeaderGap:
    header: str
    url: str
    value: str | None


@dataclass(frozen=True, slots=True)
class _TlsGap:
    endpoint: str
    issue: str
    protocol: str | None
    days_remaining: int | None


@dataclass(frozen=True, slots=True)
class _ExposedFile:
    url: str
    label: str
    severity: Severity


class ConfigAnalysisModule(BaseModule[ConfigAnalysisConfig]):
    name = "Configuration analysis"
    slug = "vuln.config"
    description = "Summarise header, TLS, and exposed-file configuration findings."
    category = ModuleCategory.VULN
    config_type = ConfigAnalysisConfig
    requires_network = False
    requires_authorization = False
    dependencies = ("active.headers", "active.tls")

    async def run(self, ctx: ExecutionContext, config: ConfigAnalysisConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)

        header_gaps = _header_gaps(ctx, config) if config.check_headers else []
        tls_gaps = _tls_gaps(ctx, config) if config.check_tls else []
        exposed_files = _exposed_files(ctx, config) if config.check_exposed_files else []

        if not header_gaps and not tls_gaps and not exposed_files:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "no header, TLS, or exposed-file evidence was available; "
                    "run active.headers, active.tls, or a fuzz module first"
                ),
            )

        findings: list[Finding] = []
        if header_gaps:
            findings.append(_header_summary(target, header_gaps))
            findings.extend(_header_findings(target, header_gaps, config))
        if tls_gaps:
            findings.append(_tls_summary(target, tls_gaps))
            findings.extend(_tls_findings(target, tls_gaps, config))
        if exposed_files:
            findings.append(_exposed_summary(target, exposed_files))
            findings.extend(_exposed_findings(target, exposed_files, config))

        notes: list[str] = []
        if not header_gaps:
            notes.append("no missing or weak security headers were recorded")
        if not tls_gaps:
            notes.append("no weak, untrusted, expired, or expiring TLS endpoints were recorded")
        if not exposed_files:
            notes.append("no sensitive-looking files were confirmed by earlier fuzz modules")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=[],
            findings=findings,
            errors=[],
            metrics={
                "header_gaps": len(header_gaps),
                "tls_gaps": len(tls_gaps),
                "exposed_files": len(exposed_files),
                "findings": len(findings),
            },
            notes=tuple(notes),
        )


def _header_gaps(ctx: ExecutionContext, config: ConfigAnalysisConfig) -> list[_HeaderGap]:
    gaps: list[_HeaderGap] = []
    seen: set[tuple[str, str]] = set()
    for asset in _url_assets(ctx, config.max_urls):
        missing = asset.attributes.get("missing_security_headers")
        weak = asset.attributes.get("weak_security_headers")
        for header in _string_list(missing):
            key = (asset.normalized, header)
            if key in seen:
                continue
            seen.add(key)
            gaps.append(_HeaderGap(header=header, url=asset.normalized, value=None))
        for header in _string_list(weak):
            key = (asset.normalized, header)
            if key in seen:
                continue
            seen.add(key)
            gaps.append(_HeaderGap(header=header, url=asset.normalized, value="weak"))
    return gaps


def _tls_gaps(ctx: ExecutionContext, config: ConfigAnalysisConfig) -> list[_TlsGap]:
    gaps: list[_TlsGap] = []
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.SERVICE or not asset.in_scope:
            continue
        if asset.attributes.get("tls") is not True:
            continue
        endpoint = asset.normalized
        protocol = asset.attributes.get("tls_protocol")
        days = asset.attributes.get("tls_days_remaining")
        days_remaining = days if isinstance(days, int) and not isinstance(days, bool) else None
        protocol_value = protocol if isinstance(protocol, str) else None
        if asset.attributes.get("tls_weak_protocol") is True:
            gaps.append(_TlsGap(endpoint, "weak_protocol", protocol_value, days_remaining))
        if asset.attributes.get("tls_expired") is True:
            gaps.append(_TlsGap(endpoint, "expired", protocol_value, days_remaining))
        if asset.attributes.get("tls_expiring") is True:
            gaps.append(_TlsGap(endpoint, "expiring", protocol_value, days_remaining))
        if asset.attributes.get("tls_trusted") is False:
            gaps.append(_TlsGap(endpoint, "untrusted", protocol_value, days_remaining))
        if len(gaps) >= config.max_findings_per_category:
            break
    return gaps


def _exposed_files(ctx: ExecutionContext, config: ConfigAnalysisConfig) -> list[_ExposedFile]:
    exposed: list[_ExposedFile] = []
    seen: set[str] = set()
    for asset in _url_assets(ctx, config.max_urls):
        source = asset.attributes.get("source")
        if not isinstance(source, str) or source not in _FUZZ_SOURCES:
            continue
        if asset.normalized in seen:
            continue
        path = urlsplit(asset.normalized).path or "/"
        for pattern, label, severity in _COMPILED_PATTERNS:
            if pattern.search(path):
                seen.add(asset.normalized)
                exposed.append(_ExposedFile(asset.normalized, label, severity))
                break
    return exposed


def _url_assets(ctx: ExecutionContext, max_urls: int) -> list[Asset]:
    selected: list[Asset] = []
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if len(selected) >= max_urls:
            break
        if asset.kind is not AssetKind.URL or not asset.in_scope:
            continue
        selected.append(asset)
    return selected


def _string_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    items: list[str] = []
    for item in value:
        if isinstance(item, str) and item and item not in items:
            items.append(item)
    return tuple(items)


def _header_summary(target: str, gaps: list[_HeaderGap]) -> Finding:
    headers = sorted({gap.header for gap in gaps})
    return Finding(
        module="vuln.config",
        type="vuln.config.headers",
        title="Security header configuration gaps",
        description=(
            f"{len(gaps)} header gap(s) across {len({gap.url for gap in gaps})} response(s) "
            "were recorded by active.headers."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "gaps": len(gaps),
            "headers": headers,
            "sample": [
                {"url": gap.url, "header": gap.header, "weak": gap.value is not None}
                for gap in gaps[:50]
            ],
        },
        references=("https://owasp.org/www-project-secure-headers/",),
        tags=("vuln", "config", "headers"),
    )


def _header_findings(
    target: str,
    gaps: list[_HeaderGap],
    config: ConfigAnalysisConfig,
) -> list[Finding]:
    grouped: dict[str, list[_HeaderGap]] = {}
    for gap in gaps:
        grouped.setdefault(gap.header, []).append(gap)
    findings: list[Finding] = []
    for header in sorted(grouped):
        items = grouped[header]
        weak = any(item.value is not None for item in items)
        findings.append(
            Finding(
                module="vuln.config",
                type="vuln.config.header_weak" if weak else "vuln.config.header_missing",
                title=(
                    f"Weak security header configuration: {header}"
                    if weak
                    else f"Missing security header: {header}"
                ),
                description=(
                    f"{len(items)} response(s) set {header} to a weak value."
                    if weak
                    else f"{len(items)} response(s) omitted the {header} header."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "header": header,
                    "weak": weak,
                    "responses": len(items),
                    "sample": [item.url for item in items[:50]],
                },
                references=("https://owasp.org/www-project-secure-headers/",),
                tags=("vuln", "config", "headers", "weak" if weak else "missing"),
            )
        )
        if len(findings) >= config.max_findings_per_category:
            break
    return findings


def _tls_summary(target: str, gaps: list[_TlsGap]) -> Finding:
    issues = sorted({gap.issue for gap in gaps})
    return Finding(
        module="vuln.config",
        type="vuln.config.tls",
        title="TLS configuration gaps",
        description=(
            f"{len(gaps)} TLS issue(s) were recorded across "
            f"{len({gap.endpoint for gap in gaps})} endpoint(s)."
        ),
        severity=Severity.MEDIUM
        if "expired" in issues or "weak_protocol" in issues
        else Severity.LOW,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "issues": issues,
            "endpoints": len({gap.endpoint for gap in gaps}),
            "sample": [
                {
                    "endpoint": gap.endpoint,
                    "issue": gap.issue,
                    "protocol": gap.protocol,
                    "days_remaining": gap.days_remaining,
                }
                for gap in gaps[:50]
            ],
        },
        references=("https://owasp.org/www-project-transport-layer-protection/",),
        tags=("vuln", "config", "tls"),
    )


def _tls_findings(
    target: str,
    gaps: list[_TlsGap],
    config: ConfigAnalysisConfig,
) -> list[Finding]:
    labels = {
        "weak_protocol": ("Weak TLS protocol", Severity.MEDIUM),
        "expired": ("Expired TLS certificate", Severity.MEDIUM),
        "expiring": ("TLS certificate nearing expiry", Severity.LOW),
        "untrusted": ("Untrusted TLS certificate", Severity.LOW),
    }
    grouped: dict[str, list[_TlsGap]] = {}
    for gap in gaps:
        grouped.setdefault(gap.issue, []).append(gap)
    findings: list[Finding] = []
    for issue in sorted(grouped):
        title, severity = labels[issue]
        items = grouped[issue]
        findings.append(
            Finding(
                module="vuln.config",
                type=f"vuln.config.tls_{issue}",
                title=title,
                description=f"{len(items)} endpoint(s) were recorded with a {issue.replace('_', ' ')} TLS condition.",
                severity=severity,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "issue": issue,
                    "endpoints": len(items),
                    "sample": [
                        {
                            "endpoint": item.endpoint,
                            "protocol": item.protocol,
                            "days_remaining": item.days_remaining,
                        }
                        for item in items[:50]
                    ],
                },
                references=("https://owasp.org/www-project-transport-layer-protection/",),
                tags=("vuln", "config", "tls", issue),
            )
        )
        if len(findings) >= config.max_findings_per_category:
            break
    return findings


def _exposed_summary(target: str, exposed: list[_ExposedFile]) -> Finding:
    return Finding(
        module="vuln.config",
        type="vuln.config.exposed_files",
        title="Sensitive-looking files exposed",
        description=(
            f"{len(exposed)} confirmed URL(s) match common sensitive-file naming "
            "patterns. Review each response before treating it as a disclosure."
        ),
        severity=max((item.severity for item in exposed), key=_severity_rank),
        confidence=Confidence.MEDIUM,
        asset_key=target,
        evidence={
            "files": len(exposed),
            "sample": [
                {"url": item.url, "label": item.label, "severity": item.severity.value}
                for item in exposed[:50]
            ],
        },
        tags=("vuln", "config", "exposed-files"),
    )


def _exposed_findings(
    target: str,
    exposed: list[_ExposedFile],
    config: ConfigAnalysisConfig,
) -> list[Finding]:
    findings: list[Finding] = []
    for item in exposed:
        findings.append(
            Finding(
                module="vuln.config",
                type="vuln.config.exposed_file",
                title=f"Exposed file: {item.label}",
                description=(
                    f"A fuzz module confirmed {item.url}; the path matches the "
                    f"{item.label} pattern. The response was not downloaded again."
                ),
                severity=item.severity,
                confidence=Confidence.MEDIUM,
                asset_key=item.url,
                evidence={"url": item.url, "label": item.label},
                tags=("vuln", "config", "exposed-files"),
            )
        )
        if len(findings) >= config.max_findings_per_category:
            break
    return findings


def _severity_rank(severity: Severity) -> int:
    order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    return order[severity]


__all__ = ["ConfigAnalysisConfig", "ConfigAnalysisModule"]
