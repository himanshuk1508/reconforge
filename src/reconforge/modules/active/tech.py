"""Active technology fingerprinting for authorized targets.

The module consumes the `url` assets emitted by `active.http`, re-fetches each
in-scope URL once through the scope-checked client, and matches response headers
and HTML markers against a bundled signature table. It never submits data,
crawls links, or probes well-known paths; each detection records the evidence
that produced it.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import authority, candidate_hosts
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_target,
)
from reconforge.net.client import HttpResult
from reconforge.scope.models import ip_literal

_HTML_SCAN_BYTES = 512 * 1024
_MAX_MATCH_CHARS = 200
# (header name, case-insensitive token, display name, category, confidence)
_HEADER_SIGNATURES: tuple[tuple[str, str, str, str, Confidence], ...] = (
    ("server", "cloudflare", "Cloudflare", "cdn", Confidence.HIGH),
    ("server", "nginx", "Nginx", "web-server", Confidence.HIGH),
    ("server", "openresty", "OpenResty", "web-server", Confidence.HIGH),
    ("server", "apache", "Apache HTTP Server", "web-server", Confidence.HIGH),
    ("server", "microsoft-iis", "Microsoft IIS", "web-server", Confidence.HIGH),
    ("server", "envoy", "Envoy", "proxy", Confidence.MEDIUM),
    ("server", "caddy", "Caddy", "web-server", Confidence.MEDIUM),
    ("server", "gunicorn", "Gunicorn", "app-server", Confidence.MEDIUM),
    ("server", "uvicorn", "Uvicorn", "app-server", Confidence.MEDIUM),
    ("x-powered-by", "php", "PHP", "language", Confidence.HIGH),
    ("x-powered-by", "asp.net", "ASP.NET", "framework", Confidence.HIGH),
    ("x-powered-by", "express", "Express", "framework", Confidence.HIGH),
    ("x-powered-by", "next.js", "Next.js", "framework", Confidence.HIGH),
    ("x-powered-by", "nuxt", "Nuxt", "framework", Confidence.MEDIUM),
    ("x-powered-by", "servlet", "Java Servlet", "framework", Confidence.MEDIUM),
    ("x-generator", "wordpress", "WordPress", "cms", Confidence.HIGH),
    ("x-generator", "drupal", "Drupal", "cms", Confidence.HIGH),
    ("x-generator", "joomla", "Joomla", "cms", Confidence.HIGH),
    ("x-aspnet-version", "", "ASP.NET", "framework", Confidence.HIGH),
    ("via", "cloudfront", "Amazon CloudFront", "cdn", Confidence.HIGH),
    ("via", "varnish", "Varnish", "cache", Confidence.HIGH),
    ("via", "akamai", "Akamai", "cdn", Confidence.MEDIUM),
    ("cf-ray", "", "Cloudflare", "cdn", Confidence.HIGH),
)
# (case-insensitive token, display name, category, confidence)
_HTML_SIGNATURES: tuple[tuple[str, str, str, Confidence], ...] = (
    ("wp-content", "WordPress", "cms", Confidence.HIGH),
    ("wp-includes", "WordPress", "cms", Confidence.HIGH),
    ("/sites/default/files/", "Drupal", "cms", Confidence.HIGH),
    ("cdn.shopify.com", "Shopify", "platform", Confidence.HIGH),
    ("_next/static", "Next.js", "framework", Confidence.HIGH),
    ("__nuxt__", "Nuxt", "framework", Confidence.MEDIUM),
    ("ng-version=", "Angular", "framework", Confidence.HIGH),
    ("data-reactroot", "React", "library", Confidence.MEDIUM),
    ("data-v-", "Vue.js", "library", Confidence.MEDIUM),
    ("jquery", "jQuery", "library", Confidence.MEDIUM),
    ("bootstrap", "Bootstrap", "library", Confidence.LOW),
    ("googletagmanager.com/gtm.js", "Google Tag Manager", "analytics", Confidence.HIGH),
    ("google-analytics.com/analytics.js", "Google Analytics", "analytics", Confidence.HIGH),
    ("gtag/js", "Google Analytics", "analytics", Confidence.MEDIUM),
    ("fonts.googleapis.com", "Google Fonts", "font", Confidence.MEDIUM),
    ("fonts.gstatic.com", "Google Fonts", "font", Confidence.MEDIUM),
)
_PATH_SIGNATURES: tuple[tuple[str, str, str, Confidence], ...] = (
    (".php", "PHP", "language", Confidence.LOW),
    (".aspx", "ASP.NET", "framework", Confidence.LOW),
    (".ashx", "ASP.NET", "framework", Confidence.LOW),
    (".jsp", "Java", "language", Confidence.LOW),
)
_GENERATOR_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,200})[\"']",
    re.IGNORECASE,
)
_GENERATOR_REVERSED_RE = re.compile(
    r"<meta[^>]+content=[\"']([^\"']{1,200})[\"'][^>]+name=[\"']generator[\"']",
    re.IGNORECASE,
)
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


@dataclass(frozen=True, slots=True)
class TechFingerprintConfig:
    """Bounds for URL selection, fetching, and detection."""

    max_urls: int = 50
    concurrency: int = 5
    max_redirects: int = 3
    fetch_html: bool = True
    max_technologies: int = 100

    def __post_init__(self) -> None:
        if not 1 <= self.max_urls <= 1000:
            raise ValueError("max_urls must be between 1 and 1000")
        if not 1 <= self.concurrency <= 50:
            raise ValueError("concurrency must be between 1 and 50")
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be between 0 and 10")
        if not isinstance(self.fetch_html, bool):
            raise ValueError("fetch_html must be a boolean")
        if not 1 <= self.max_technologies <= 500:
            raise ValueError("max_technologies must be between 1 and 500")


@dataclass(slots=True)
class _Detection:
    category: str
    confidence: Confidence
    sources: set[str] = field(default_factory=set)
    matches: set[str] = field(default_factory=set)
    versions: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class _Fetched:
    url: str
    host: str
    headers: dict[str, str]
    html: str | None


class ActiveTechModule(BaseModule[TechFingerprintConfig]):
    name = "Active technology fingerprinting"
    slug = "active.tech"
    description = "Fingerprint web technologies from scoped headers and HTML."
    category = ModuleCategory.ACTIVE
    config_type = TechFingerprintConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.http",)

    async def run(self, ctx: ExecutionContext, config: TechFingerprintConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        collected, url_assets = _collected(ctx, target, config.max_urls)
        if not collected:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none are in-scope web URLs to fingerprint",
                )
            collected = _fallback_targets(ctx, target, config)
            if not collected:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web target was available to fingerprint",
                )
            notes = ["no URL assets were available; probing hosts directly"]
        else:
            notes = ["fingerprinting the URLs collected by active.http"]
        if not config.fetch_html:
            stored = [url for url in collected if _stored_headers(ctx, url) is not None]
            if not stored:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="fetch_html is disabled and no stored response headers are available",
                )

        ctx.check_cancelled()
        semaphore = asyncio.Semaphore(config.concurrency)
        errors: list[ModuleError] = []
        failures: list[str] = []

        async def inspect(url: str) -> _Fetched | None:
            async with semaphore:
                ctx.check_cancelled()
                if not config.fetch_html:
                    stored = _stored_headers(ctx, url)
                    if stored is None:
                        return None
                    return _Fetched(url=url, host=_host(url), headers=stored, html=None)
                try:
                    result = await ctx.http.request(
                        "GET",
                        url,
                        max_redirects=config.max_redirects,
                    )
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    return None
                except ReconForgeError:
                    failures.append(url)
                    return None
                return _fetched(result)

        outcomes = await asyncio.gather(*(inspect(url) for url in collected))
        fetched = [item for item in outcomes if item is not None]

        detections: dict[str, _Detection] = {}
        for item in fetched:
            _detect(item, detections)
            _detect_generator(item, detections)

        selected = dict(list(detections.items())[: config.max_technologies])
        truncated = len(detections) > config.max_technologies

        assets: dict[str, Asset] = {}
        for display, detection in selected.items():
            asset = _technology_asset(display, detection)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        if errors:
            notes.append("one or more fetches were blocked by scope")
        if failures:
            notes.append(f"{len(failures)} fetch(es) failed before a response")
        if not fetched:
            notes.append("no URL returned content to fingerprint")
        if truncated:
            notes.append("technologies were truncated to the configured cap")
        if not selected and fetched:
            notes.append("no signature matched a known technology")

        findings: list[Finding] = []
        if selected:
            findings.append(_summary_finding(target, selected, len(fetched)))

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics={
                "urls": len(collected),
                "fetched": len(fetched),
                "technologies": len(selected),
                "truncated": float(truncated),
                "failed": len(failures),
                "errors": len(errors),
            },
            notes=tuple(notes),
        )


def _collected(
    ctx: ExecutionContext,
    target: str,
    max_urls: int,
) -> tuple[list[str], int]:
    ip_target = ip_literal(target) is not None
    selected: list[str] = []
    seen: set[str] = set()
    url_assets = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.URL or not asset.in_scope:
            continue
        host = _host(asset.normalized)
        if not host:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        url_assets += 1
        if asset.normalized in seen or len(selected) >= max_urls:
            continue
        seen.add(asset.normalized)
        selected.append(asset.normalized)
    return selected, url_assets


def _fallback_targets(
    ctx: ExecutionContext,
    target: str,
    config: TechFingerprintConfig,
) -> list[str]:
    schemes = ("https", "http")
    return [
        f"{scheme}://{authority(host)}/"
        for host in candidate_hosts(ctx, target, config.max_urls)
        for scheme in schemes
    ][: config.max_urls]


def _stored_headers(ctx: ExecutionContext, url: str) -> dict[str, str] | None:
    for asset in ctx.known_assets:
        if asset.kind is AssetKind.URL and asset.normalized == url:
            return _headers(asset.attributes.get("headers"))
    return None


def _fetched(result: HttpResult) -> _Fetched:
    content_type = (result.header("content-type") or "").casefold()
    html: str | None = None
    if not content_type or "html" in content_type:
        html = result.content[:_HTML_SCAN_BYTES].decode("utf-8", errors="replace")
    return _Fetched(
        url=result.url,
        host=_host(result.url),
        headers={key.casefold(): value for key, value in result.headers.items()},
        html=html,
    )


def _headers(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict) or not value:
        return None
    selected: dict[str, str] = {}
    for name, header_value in value.items():
        if isinstance(name, str) and isinstance(header_value, str) and header_value:
            selected[name.casefold()] = header_value[:_MAX_MATCH_CHARS]
    return selected or None


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").casefold()


def _detect(item: _Fetched, detections: dict[str, _Detection]) -> None:
    path = urlsplit(item.url).path.casefold()
    for name, value in item.headers.items():
        lowered = value.casefold()
        for header, token, display, category, confidence in _HEADER_SIGNATURES:
            if header != name or (token and token not in lowered):
                continue
            _record(
                detections,
                display,
                category,
                confidence,
                "header",
                f"{name}: {value}",
                item,
            )
            _version(display, value, detections)
    for token, display, category, confidence in _PATH_SIGNATURES:
        if path.endswith(token):
            _record(detections, display, category, confidence, "url", item.url, item)
    if item.html is None:
        return
    lowered_html = item.html.casefold()
    for token, display, category, confidence in _HTML_SIGNATURES:
        if token in lowered_html:
            _record(detections, display, category, confidence, "html", token, item)


def _detect_generator(item: _Fetched, detections: dict[str, _Detection]) -> None:
    if item.html is None:
        return
    for pattern in (_GENERATOR_RE, _GENERATOR_REVERSED_RE):
        match = pattern.search(item.html)
        if match is None:
            continue
        content = " ".join(match.group(1).split())
        if not content:
            continue
        display = _VERSION_RE.sub("", content).strip(" -/") or content
        _record(
            detections,
            display,
            "cms",
            Confidence.HIGH,
            "meta",
            f"generator: {content}",
            item,
        )
        _version(display, content, detections)
        return


def _record(
    detections: dict[str, _Detection],
    display: str,
    category: str,
    confidence: Confidence,
    source: str,
    evidence: str,
    item: _Fetched,
) -> None:
    detection = detections.setdefault(display, _Detection(category, confidence))
    if _rank(confidence) > _rank(detection.confidence):
        detection.confidence = confidence
    detection.sources.add(source)
    detection.matches.add(evidence[:_MAX_MATCH_CHARS])
    detection.hosts.add(item.host)
    detection.urls.add(item.url)


def _version(display: str, value: str, detections: dict[str, _Detection]) -> None:
    detection = detections.get(display)
    if detection is None:
        return
    for version in _VERSION_RE.findall(value):
        detection.versions.add(version)


def _rank(confidence: Confidence) -> int:
    return {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}[confidence]


def _technology_asset(display: str, detection: _Detection) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.TECHNOLOGY,
            display,
            attributes={
                "source": "active.tech",
                "category": detection.category,
                "confidence": detection.confidence.value,
                "sources": sorted(detection.sources),
                "matches": sorted(detection.matches)[:20],
                "hosts": sorted(detection.hosts)[:20],
                "urls": sorted(detection.urls)[:20],
                "versions": sorted(detection.versions),
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    selected: dict[str, _Detection],
    fetched: int,
) -> Finding:
    return Finding(
        module="active.tech",
        type="active.tech",
        title="Web technologies fingerprinted",
        description=(
            f"{len(selected)} technology signature(s) were matched across "
            f"{fetched} in-scope response(s)."
        ),
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        asset_key=target,
        evidence={
            "technologies": [
                {
                    "name": display,
                    "category": detection.category,
                    "confidence": detection.confidence.value,
                    "sources": sorted(detection.sources),
                    "versions": sorted(detection.versions),
                }
                for display, detection in selected.items()
            ],
            "responses": fetched,
        },
        tags=("active", "technology", "fingerprint"),
    )


__all__ = ["ActiveTechModule", "TechFingerprintConfig"]
