"""Bounded HTTP probing for authorized targets.

The module prefers the web `service` assets emitted by `active.services` and
falls back to the target plus earlier in-scope host assets when no service assets
exist. Every request is `GET` through the shared scope-checked client, which
revalidates each redirect hop. It records status, title, final URL, redirect
chain, response hash, and basic response metadata; it never submits data,
authenticates, or crawls links.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_url
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import authority, candidate_hosts, curated_headers
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_target,
    url_asset,
)
from reconforge.scope.models import ip_literal

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_TITLE_SCAN_BYTES = 256 * 1024
_MAX_TITLE_CHARS = 200
_MAX_HEADER_CHARS = 256
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True, slots=True)
class HttpProbeConfig:
    """Host, protocol, and redirect bounds for the HTTP probe."""

    max_hosts: int = 50
    concurrency: int = 5
    schemes: tuple[str, ...] = ("https", "http")
    max_redirects: int = 5

    def __post_init__(self) -> None:
        if not 1 <= self.max_hosts <= 1000:
            raise ValueError("max_hosts must be between 1 and 1000")
        if not 1 <= self.concurrency <= 50:
            raise ValueError("concurrency must be between 1 and 50")
        raw: object = self.schemes
        if isinstance(raw, str):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("schemes must be a list")
        normalized: list[str] = []
        for item in raw:
            scheme = str(item).strip().casefold()
            if scheme not in _ALLOWED_SCHEMES:
                raise ValueError(f"unsupported scheme: {item!r}")
            if scheme not in normalized:
                normalized.append(scheme)
        if not normalized:
            raise ValueError("at least one scheme is required")
        object.__setattr__(self, "schemes", tuple(normalized))
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be between 0 and 10")


@dataclass(frozen=True, slots=True)
class _Target:
    host: str
    urls: tuple[str, ...]
    port: int | None
    source: str


@dataclass(frozen=True, slots=True)
class _Probed:
    target: _Target
    url: str
    status_code: int
    title: str | None
    sha256: str
    content_length: int
    server: str | None
    content_type: str | None
    headers: dict[str, str]
    redirects: tuple[str, ...]
    elapsed_ms: float


class ActiveHttpModule(BaseModule[HttpProbeConfig]):
    name = "Active HTTP probing"
    slug = "active.http"
    description = "Probe in-scope web services for status, title, redirects, and hashes."
    category = ModuleCategory.ACTIVE
    config_type = HttpProbeConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.services",)

    async def run(self, ctx: ExecutionContext, config: HttpProbeConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        service_targets, service_assets = _service_targets(ctx, target, config.max_hosts)

        if service_assets and not service_targets:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="service assets exist but none identified as a web service",
            )

        if service_targets:
            targets = service_targets
            notes = ["probing web services identified earlier in the scan"]
        else:
            targets = _fallback_targets(ctx, target, config)
            notes = ["no web service assets were available; probing hosts directly"]
        if not targets:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no in-scope web target was available to probe",
            )

        ctx.check_cancelled()
        semaphore = asyncio.Semaphore(config.concurrency)

        async def probe(item: _Target) -> _Probed | None:
            async with semaphore:
                ctx.check_cancelled()
                for url in item.urls:
                    try:
                        result = await ctx.http.request(
                            "GET",
                            url,
                            max_redirects=config.max_redirects,
                        )
                    except ScopeViolation as exc:
                        errors.append(module_error(self.slug, exc))
                        continue
                    except ReconForgeError:
                        failures.append(url)
                        continue
                    return _Probed(
                        target=item,
                        url=result.url,
                        status_code=result.status_code,
                        title=_extract_title(result.content),
                        sha256=hashlib.sha256(result.content).hexdigest(),
                        content_length=len(result.content),
                        server=_header(result.header("server")),
                        content_type=_header(result.header("content-type")),
                        headers=curated_headers(result.headers),
                        redirects=result.redirects,
                        elapsed_ms=round(result.elapsed_ms, 3),
                    )
                return None

        errors: list[ModuleError] = []
        failures: list[str] = []
        outcomes = await asyncio.gather(*(probe(item) for item in targets))

        probed = [item for item in outcomes if item is not None]
        assets: dict[str, Asset] = {}
        for item in probed:
            asset = _response_asset(ctx, item)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        if errors:
            notes.append("one or more probes were blocked by scope")
        if failures:
            notes.append(f"{len(failures)} probe(s) failed before a response")
        if not probed:
            notes.append("no web target returned an HTTP response")

        findings: list[Finding] = []
        if probed:
            findings.append(_summary_finding(target, probed))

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
                "hosts": len({item.host for item in targets}),
                "targets": len(targets),
                "responded": len(probed),
                "redirected": sum(1 for item in probed if item.redirects),
                "failed": len(failures),
                "errors": len(errors),
            },
            notes=tuple(notes),
        )


def _service_targets(
    ctx: ExecutionContext,
    target: str,
    max_hosts: int,
) -> tuple[list[_Target], int]:
    """Return web targets from earlier service assets and the service count."""

    ip_target = ip_literal(target) is not None
    selected: dict[tuple[str, int], _Target] = {}
    hosts: set[str] = set()
    service_assets = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.SERVICE or not asset.in_scope:
            continue
        host = asset.attributes.get("host")
        port = asset.attributes.get("port")
        scheme = asset.attributes.get("http_scheme")
        if not isinstance(host, str) or not host:
            continue
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        service_assets += 1
        if scheme not in _ALLOWED_SCHEMES or (host, port) in selected:
            continue
        if host not in hosts and len(hosts) >= max_hosts:
            continue
        hosts.add(host)
        source = asset.attributes.get("source")
        selected[(host, port)] = _Target(
            host=host,
            urls=(f"{scheme}://{authority(host)}:{port}/",),
            port=port,
            source=source if isinstance(source, str) else "active.services",
        )
    return list(selected.values()), service_assets


def _fallback_targets(
    ctx: ExecutionContext,
    target: str,
    config: HttpProbeConfig,
) -> list[_Target]:
    """Probe known hosts directly when no service assets are available."""

    return [
        _Target(
            host=host,
            urls=tuple(f"{scheme}://{authority(host)}/" for scheme in config.schemes),
            port=None,
            source="active.http",
        )
        for host in candidate_hosts(ctx, target, config.max_hosts)
    ]


def _response_asset(ctx: ExecutionContext, item: _Probed) -> Asset | None:
    try:
        final_url = normalize_url(item.url)
    except ValidationError:
        return None
    parsed = urlsplit(final_url)
    scheme = parsed.scheme
    port = parsed.port or _DEFAULT_PORTS.get(scheme)
    attributes: dict[str, object] = {
        "source": "active.http",
        "host": item.target.host,
        "target_source": item.target.source,
        "status_code": item.status_code,
        "final_url": final_url,
        "redirects": list(item.redirects),
        "redirected": bool(item.redirects),
        "content_sha256": item.sha256,
        "content_length": item.content_length,
        "elapsed_ms": item.elapsed_ms,
        "scheme": scheme,
    }
    if item.target.port is not None:
        attributes["port"] = item.target.port
    elif port is not None:
        attributes["port"] = port
    if item.title:
        attributes["title"] = item.title
    if item.server:
        attributes["server"] = item.server
    if item.content_type:
        attributes["content_type"] = item.content_type
    if item.headers:
        attributes["headers"] = item.headers
    return url_asset(ctx, final_url, attributes=attributes)


def _extract_title(content: bytes) -> str | None:
    match = _TITLE_RE.search(content[:_TITLE_SCAN_BYTES])
    if match is None:
        return None
    decoded = match.group(1).decode("utf-8", errors="replace")
    collapsed = " ".join(html.unescape(decoded).split())
    if not collapsed:
        return None
    return collapsed[:_MAX_TITLE_CHARS]


def _header(value: str | None) -> str | None:
    if not value:
        return None
    collapsed = " ".join(value.split())
    return collapsed[:_MAX_HEADER_CHARS] or None


def _summary_finding(target: str, probed: list[_Probed]) -> Finding:
    return Finding(
        module="active.http",
        type="active.http",
        title="HTTP responses collected",
        description=(
            f"{len(probed)} in-scope web target(s) returned an HTTP response "
            "to a single GET request."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "targets": len(probed),
            "redirected": sum(1 for item in probed if item.redirects),
            "sample": [
                {
                    "host": item.target.host,
                    "url": item.url,
                    "status": item.status_code,
                    "title": item.title,
                    "redirects": len(item.redirects),
                }
                for item in probed[:50]
            ],
        },
        tags=("active", "http", "probe"),
    )


__all__ = ["ActiveHttpModule", "HttpProbeConfig"]
