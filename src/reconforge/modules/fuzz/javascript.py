"""Static endpoint extraction from in-scope JavaScript.

The module never executes JavaScript. It collects script URLs from earlier URL
assets, fetches bounded HTML pages once to find external and inline scripts, and
then applies bounded regular expressions to the script text. Absolute URLs and
root-relative paths become ``url`` assets only when the scope matcher accepts
them. Static assets and template routes are discarded to keep results useful.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from html import unescape
from urllib.parse import urljoin, urlsplit, urlunsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_url
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz._shared import (
    fallback_seed_directories,
    target_url_assets,
)
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.net.client import HttpResult

_MAX_URL_CHARS = 2048
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"'\s>]{1,2048})["']""",
    re.IGNORECASE,
)
_INLINE_SCRIPT_RE = re.compile(
    r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>",
    re.IGNORECASE | re.DOTALL,
)
_REFERENCE_RE = re.compile(
    r"""["'`]((?:https?:)?//[^"'`\s<>]{1,2048}|/[^"'`\s<>]{0,2047})["'`]""",
    re.IGNORECASE,
)
_SCRIPT_SUFFIXES = (".js", ".mjs")
_SCRIPT_MEDIA_TYPES = ("javascript", "ecmascript")
_STATIC_SUFFIXES = (
    ".7z",
    ".avi",
    ".bmp",
    ".css",
    ".doc",
    ".docx",
    ".eot",
    ".gif",
    ".gz",
    ".htm",
    ".html",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".m4a",
    ".map",
    ".mjs",
    ".mov",
    ".mp3",
    ".mp4",
    ".pdf",
    ".png",
    ".ppt",
    ".pptx",
    ".rar",
    ".svg",
    ".tar",
    ".tif",
    ".tiff",
    ".ttf",
    ".wav",
    ".webm",
    ".webp",
    ".woff",
    ".woff2",
    ".xls",
    ".xlsx",
    ".zip",
)
_STATIC_PREFIXES = (
    "/_next/static/",
    "/assets/js/",
    "/build/static/",
    "/dist/",
    "/node_modules/",
    "/static/js/",
)


@dataclass(frozen=True, slots=True)
class ScriptConfig:
    """Page, script, extraction, and request bounds."""

    max_pages: int = 5
    max_scripts: int = 25
    max_extracted: int = 500
    max_script_bytes: int = 1024 * 1024
    max_html_bytes: int = 512 * 1024
    max_inline_bytes: int = 256 * 1024
    include_inline: bool = True
    concurrency: int = 5
    max_redirects: int = 1

    def __post_init__(self) -> None:
        if not 1 <= self.max_pages <= 25:
            raise ValueError("max_pages must be between 1 and 25")
        if not 1 <= self.max_scripts <= 200:
            raise ValueError("max_scripts must be between 1 and 200")
        if not 1 <= self.max_extracted <= 10_000:
            raise ValueError("max_extracted must be between 1 and 10000")
        if not 4096 <= self.max_script_bytes <= 4 * 1024 * 1024:
            raise ValueError("max_script_bytes must be between 4096 and 4194304")
        if not 4096 <= self.max_html_bytes <= 4 * 1024 * 1024:
            raise ValueError("max_html_bytes must be between 4096 and 4194304")
        if not 4096 <= self.max_inline_bytes <= 1024 * 1024:
            raise ValueError("max_inline_bytes must be between 4096 and 1048576")
        if not isinstance(self.include_inline, bool):
            raise ValueError("include_inline must be a boolean")
        if not 1 <= self.concurrency <= 25:
            raise ValueError("concurrency must be between 1 and 25")
        if not 0 <= self.max_redirects <= 3:
            raise ValueError("max_redirects must be between 0 and 3")


@dataclass(frozen=True, slots=True)
class _Script:
    """One script body and the URL used to resolve its relative references."""

    url: str
    inline: bool
    text: str


class FuzzJavaScriptModule(BaseModule[ScriptConfig]):
    name = "JavaScript endpoint extraction"
    slug = "fuzz.js"
    description = "Extract in-scope endpoint references from JavaScript without executing it."
    category = ModuleCategory.FUZZ
    config_type = ScriptConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: ScriptConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which script collection requires",
            )

        assets, _ = target_url_assets(ctx, target)
        page_urls: list[str] = []
        script_urls: list[str] = []
        for asset in assets:
            if _is_script_asset(asset):
                if asset.normalized not in script_urls:
                    script_urls.append(asset.normalized)
            elif asset.normalized not in page_urls:
                page_urls.append(asset.normalized)

        truncated = False
        if page_urls:
            if len(page_urls) > config.max_pages:
                truncated = True
                page_urls = page_urls[: config.max_pages]
            notes = [f"collecting scripts from {len(page_urls)} in-scope page(s)"]
        else:
            fallback = list(fallback_seed_directories(ctx, target, config.max_pages))
            if not fallback:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope page was available for script collection",
                )
            page_urls = fallback
            notes = ["no page URL assets were available; collecting scripts from the target root"]

        ctx.check_cancelled()
        errors: list[ModuleError] = []
        semaphore = asyncio.Semaphore(config.concurrency)
        page_requests = 0
        page_failures = 0
        script_requests = 0
        script_failures = 0
        inline_count = 0
        inline_remaining = config.max_inline_bytes
        out_of_scope = 0
        scripts: list[_Script] = []
        seen_scripts: set[str] = set(script_urls)

        async def fetch(url: str) -> HttpResult:
            async with semaphore:
                ctx.check_cancelled()
                return await ctx.http.request("GET", url, max_redirects=config.max_redirects)

        async def collect_page(url: str) -> tuple[str, list[str], list[str], bool]:
            nonlocal page_requests, page_failures, inline_count, inline_remaining, truncated
            if not ctx.scope.matcher.check_url(url, "GET").allowed:
                return url, [], [], True
            page_requests += 1
            try:
                result = await fetch(url)
            except ScopeViolation as exc:
                errors.append(module_error(self.slug, exc))
                return url, [], [], True
            except ReconForgeError as exc:
                ctx.logger.debug("script page request failed for %s: %s", url, exc)
                page_failures += 1
                return url, [], [], False

            final_url = _normalized_or(result.url, url)
            content_type = (result.header("content-type") or "").casefold()
            if _is_script_type(content_type):
                text = result.content[: config.max_script_bytes].decode("utf-8", errors="replace")
                scripts.append(_Script(url=final_url, inline=False, text=text))
                return final_url, [], [], False

            html = result.content[: config.max_html_bytes].decode("utf-8", errors="replace")
            sources = list(script_sources(html, final_url, config.max_scripts + 1))
            if len(sources) > config.max_scripts:
                truncated = True
                sources = sources[: config.max_scripts]
            inline: list[str] = []
            if config.include_inline and inline_remaining > 0:
                texts = inline_scripts(html, inline_remaining)
                for text in texts:
                    if not text.strip():
                        continue
                    consumed = len(text)
                    inline_remaining = max(0, inline_remaining - consumed)
                    inline_count += 1
                    inline.append(text)
                    if inline_remaining <= 0:
                        break
            return final_url, sources, inline, False

        page_outcomes = await asyncio.gather(*(collect_page(url) for url in page_urls))
        for page_url, sources, inline, blocked in page_outcomes:
            if blocked:
                out_of_scope += 1
            for text in inline:
                scripts.append(_Script(url=page_url, inline=True, text=text))
            for source in sources:
                if source in seen_scripts:
                    continue
                seen_scripts.add(source)
                script_urls.append(source)

        selected_scripts = script_urls[: config.max_scripts]
        if len(script_urls) > len(selected_scripts):
            truncated = True

        async def collect_script(url: str) -> None:
            nonlocal script_requests, script_failures, out_of_scope
            if not ctx.scope.matcher.check_url(url, "GET").allowed:
                out_of_scope += 1
                return
            script_requests += 1
            try:
                result = await fetch(url)
            except ScopeViolation as exc:
                errors.append(module_error(self.slug, exc))
                return
            except ReconForgeError as exc:
                ctx.logger.debug("script request failed for %s: %s", url, exc)
                script_failures += 1
                return
            text = result.content[: config.max_script_bytes].decode("utf-8", errors="replace")
            scripts.append(_Script(url=_normalized_or(result.url, url), inline=False, text=text))

        await asyncio.gather(*(collect_script(url) for url in selected_scripts))

        endpoints: dict[str, set[str]] = {}
        references = 0
        for script in scripts:
            remaining = config.max_extracted - len(endpoints)
            if remaining <= 0:
                truncated = True
                break
            found = endpoint_references(script.text, script.url, remaining)
            references += len(found)
            for reference in found:
                if not ctx.scope.matcher.check_url(reference, "GET").allowed:
                    out_of_scope += 1
                    continue
                endpoints.setdefault(reference, set()).add(script.url)
            if len(endpoints) >= config.max_extracted:
                truncated = True
                break

        assets_out: list[Asset] = []
        for url in sorted(endpoints):
            endpoint_asset = _endpoint_asset(url, endpoints[url])
            if endpoint_asset is not None:
                assets_out.append(endpoint_asset)

        if not scripts and not endpoints:
            notes.append("no JavaScript body or endpoint reference was collected")
        if inline_count:
            notes.append(f"{inline_count} inline script(s) were parsed")
        if out_of_scope:
            notes.append(f"{out_of_scope} page, script, or reference(s) were outside scope")
        if page_failures:
            notes.append(f"{page_failures} page request(s) failed before a response")
        if script_failures:
            notes.append(f"{script_failures} script request(s) failed before a response")
        if errors:
            notes.append("one or more requests were blocked by scope")
        if truncated:
            notes.append("script or endpoint collection stopped at the configured limit")

        findings: list[Finding] = []
        if endpoints:
            findings.append(_summary_finding(target, scripts, endpoints))

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=assets_out,
            findings=findings,
            errors=errors,
            metrics={
                "pages": len(page_urls),
                "page_requests": page_requests,
                "page_failures": page_failures,
                "scripts": len(scripts),
                "script_requests": script_requests,
                "script_failures": script_failures,
                "inline_scripts": inline_count,
                "references": references,
                "endpoints": len(endpoints),
                "out_of_scope": out_of_scope,
                "errors": len(errors),
                "truncated": float(truncated),
            },
            notes=tuple(notes),
        )


def script_sources(html: str, base_url: str, limit: int) -> tuple[str, ...]:
    """Return bounded, normalized ``<script src>`` URLs from HTML."""

    if limit < 1:
        raise ValueError("limit must be positive")
    selected: list[str] = []
    seen: set[str] = set()
    for raw in _SCRIPT_SRC_RE.findall(html):
        if len(selected) >= limit:
            break
        candidate = urljoin(base_url, unescape(raw))
        try:
            normalized = normalize_url(candidate)
        except ValidationError:
            continue
        if urlsplit(normalized).scheme.casefold() not in {"http", "https"}:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        selected.append(normalized)
    return tuple(selected)


def inline_scripts(html: str, limit: int) -> tuple[str, ...]:
    """Return bounded bodies of inline ``<script>`` blocks."""

    if limit < 1:
        raise ValueError("limit must be positive")
    selected: list[str] = []
    remaining = limit
    for match in _INLINE_SCRIPT_RE.finditer(html):
        if remaining <= 0:
            break
        text = match.group(1)
        if not text.strip():
            continue
        chunk = text[:remaining]
        remaining -= len(chunk)
        selected.append(chunk)
    return tuple(selected)


def endpoint_references(script: str, script_url: str, limit: int) -> tuple[str, ...]:
    """Extract absolute URLs and root-relative endpoint paths from script text."""

    if limit < 1:
        raise ValueError("limit must be positive")
    parsed_script = urlsplit(script_url)
    if parsed_script.scheme not in {"http", "https"} or not parsed_script.hostname:
        return ()
    origin = urlunsplit((parsed_script.scheme, parsed_script.netloc, "", "", ""))
    text = script.replace("\\/", "/")

    selected: list[str] = []
    seen: set[str] = set()
    for raw in _REFERENCE_RE.findall(text):
        if len(selected) >= limit:
            break
        if raw.startswith("//"):
            candidate = f"{parsed_script.scheme}:{raw}"
        elif raw.startswith("/"):
            candidate = f"{origin}{raw}"
        else:
            candidate = raw
        try:
            normalized = normalize_url(unescape(candidate))
        except ValidationError:
            continue
        parsed = urlsplit(normalized)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            continue
        path = parsed.path or "/"
        if _skip_reference(path):
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        selected.append(normalized)
    return tuple(selected)


def _skip_reference(path: str) -> bool:
    if path == "/" or len(path) > _MAX_URL_CHARS:
        return True
    folded = path.casefold()
    if folded.endswith(_STATIC_SUFFIXES):
        return True
    if any(folded.startswith(prefix) for prefix in _STATIC_PREFIXES):
        return True
    if any(marker in path for marker in ("..", "\\", "${", "{", "}")):
        return True
    segments = [segment for segment in path.split("/") if segment]
    if not segments:
        return True
    return any(segment.startswith(":") for segment in segments)


def _is_script_asset(asset: Asset) -> bool:
    if urlsplit(asset.normalized).path.casefold().endswith(_SCRIPT_SUFFIXES):
        return True
    content_type = str(asset.attributes.get("content_type", "")).casefold()
    return _is_script_type(content_type)


def _is_script_type(content_type: str) -> bool:
    return any(marker in content_type for marker in _SCRIPT_MEDIA_TYPES)


def _normalized_or(value: str, fallback: str) -> str:
    try:
        return normalize_url(value)
    except ValidationError:
        return fallback


def _endpoint_asset(url: str, sources: set[str]) -> Asset | None:
    ordered = sorted(sources)
    try:
        return Asset.create(
            AssetKind.URL,
            url,
            attributes={
                "source": "fuzz.js",
                "from_javascript": True,
                "endpoint_reference": True,
                "discovered_from": ordered[0],
                "sources": ordered[:10],
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    scripts: list[_Script],
    endpoints: dict[str, set[str]],
) -> Finding:
    ordered = sorted(endpoints)
    return Finding(
        module="fuzz.js",
        type="fuzz.js",
        title="Endpoint references extracted from JavaScript",
        description=(
            f"{len(ordered)} in-scope endpoint reference(s) were extracted from "
            f"{len(scripts)} script body; no JavaScript was executed."
        ),
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        asset_key=target,
        evidence={
            "scripts": len(scripts),
            "inline_scripts": sum(1 for script in scripts if script.inline),
            "endpoints": [
                {
                    "url": url,
                    "sources": sorted(endpoints[url])[:3],
                }
                for url in ordered[:100]
            ],
        },
        tags=("fuzz", "javascript", "static"),
    )


__all__ = [
    "FuzzJavaScriptModule",
    "ScriptConfig",
    "endpoint_references",
    "inline_scripts",
    "script_sources",
]
