"""Bounded, same-scope web crawling for authorized targets.

The module seeds from the `url` assets emitted by `active.http`, follows links
only inside the authorized scope, and stops at configurable depth and page
limits. It respects `robots.txt` by default, uses declared sitemaps to seed
additional in-scope URLs, and never submits forms or sends non-GET requests.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import urljoin, urlsplit, urlunsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_url
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import authority, candidate_hosts
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.net.client import HttpResult
from reconforge.scope.models import ip_literal

_HTML_SCAN_BYTES = 512 * 1024
_ROBOTS_SCAN_BYTES = 128 * 1024
_SITEMAP_SCAN_BYTES = 512 * 1024
_MAX_URL_CHARS = 2048
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#\s]{1,2048})["']""", re.IGNORECASE)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,2048})\s*</loc>", re.IGNORECASE)
_COMMENT_RE = re.compile(r"#.*$")
_SKIP_SUFFIXES = (
    ".7z",
    ".avi",
    ".bmp",
    ".css",
    ".csv",
    ".doc",
    ".docx",
    ".eot",
    ".gif",
    ".gz",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".json",
    ".m4a",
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
    ".xml",
    ".zip",
)


@dataclass(frozen=True, slots=True)
class CrawlConfig:
    """Bounds for seeds, traversal, robots, sitemaps, and concurrency."""

    max_pages: int = 50
    max_depth: int = 2
    concurrency: int = 5
    max_links_per_page: int = 200
    max_redirects: int = 2
    respect_robots: bool = True
    use_sitemaps: bool = True
    max_sitemaps: int = 3

    def __post_init__(self) -> None:
        if not 1 <= self.max_pages <= 500:
            raise ValueError("max_pages must be between 1 and 500")
        if not 0 <= self.max_depth <= 5:
            raise ValueError("max_depth must be between 0 and 5")
        if not 1 <= self.concurrency <= 32:
            raise ValueError("concurrency must be between 1 and 32")
        if not 1 <= self.max_links_per_page <= 500:
            raise ValueError("max_links_per_page must be between 1 and 500")
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be between 0 and 10")
        if not isinstance(self.respect_robots, bool):
            raise ValueError("respect_robots must be a boolean")
        if not isinstance(self.use_sitemaps, bool):
            raise ValueError("use_sitemaps must be a boolean")
        if not 0 <= self.max_sitemaps <= 10:
            raise ValueError("max_sitemaps must be between 0 and 10")


@dataclass(frozen=True, slots=True)
class _Rule:
    path: str
    allow: bool


@dataclass(slots=True)
class _Robots:
    rules: list[_Rule] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)
    unavailable: bool = False


@dataclass(frozen=True, slots=True)
class _Pending:
    url: str
    depth: int
    discovered_from: str | None


@dataclass(frozen=True, slots=True)
class _Page:
    url: str
    status_code: int
    content_type: str
    depth: int
    discovered_from: str | None
    links: tuple[str, ...]


class ActiveCrawlModule(BaseModule[CrawlConfig]):
    name = "Bounded web crawler"
    slug = "active.crawl"
    description = "Crawl in-scope pages within depth, page, and robots limits."
    category = ModuleCategory.ACTIVE
    config_type = CrawlConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.http",)

    async def run(self, ctx: ExecutionContext, config: CrawlConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which crawling requires",
            )

        urls, url_assets = _collected(ctx, target, config.max_pages)
        if not urls:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none are in-scope web URLs to crawl",
                )
            urls = _fallback_targets(ctx, target, config)
            if not urls:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web target was available to crawl",
                )
            notes = ["no URL assets were available; crawling hosts directly"]
        else:
            notes = ["crawling from the URLs collected by active.http"]

        errors: list[ModuleError] = []
        robots_cache: dict[str, _Robots] = {}
        robots_lock = asyncio.Lock()
        origin_count = 0

        async def origin_rules(origin: str) -> _Robots:
            nonlocal origin_count
            if origin in robots_cache:
                return robots_cache[origin]
            async with robots_lock:
                cached = robots_cache.get(origin)
                if cached is not None:
                    return cached
                robots = await _load_robots(ctx, origin, errors)
                robots_cache[origin] = robots
                origin_count += 1
                return robots

        pending: list[_Pending] = [_Pending(url=url, depth=0, discovered_from=None) for url in urls]
        queued = set(urls)
        sitemaps: list[str] = []
        if config.use_sitemaps and config.max_sitemaps:
            seeds, sitemaps, sitemap_errors = await _sitemap_seeds(ctx, urls, origin_rules, config)
            errors.extend(sitemap_errors)
            for url in seeds:
                if url in queued:
                    continue
                queued.add(url)
                pending.append(_Pending(url=url, depth=0, discovered_from="sitemap"))
            if sitemaps:
                notes.append(f"seeded from {len(sitemaps)} sitemap(s)")

        pages: list[_Page] = []
        discovered = 0
        out_of_scope = 0
        robots_blocked = 0
        failed = 0
        truncated = False
        semaphore = asyncio.Semaphore(config.concurrency)

        async def fetch(item: _Pending) -> _Page | None:
            nonlocal robots_blocked, out_of_scope, failed
            async with semaphore:
                ctx.check_cancelled()
                try:
                    normalized = normalize_url(item.url)
                except ValidationError:
                    out_of_scope += 1
                    return None
                if config.respect_robots:
                    robots = await origin_rules(_origin(normalized))
                    if not _allowed_by_robots(normalized, robots):
                        robots_blocked += 1
                        return None
                try:
                    result = await ctx.http.request(
                        "GET",
                        item.url,
                        max_redirects=config.max_redirects,
                    )
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    return None
                except ReconForgeError:
                    failed += 1
                    return None
            return _page(result, item, config)

        while pending and len(pages) < config.max_pages:
            ctx.check_cancelled()
            room = config.max_pages - len(pages)
            batch, pending = pending[:room], pending[room:]
            outcomes = await asyncio.gather(*(fetch(item) for item in batch))
            for page in outcomes:
                if page is None:
                    continue
                pages.append(page)
                if page.depth >= config.max_depth:
                    continue
                for link in page.links:
                    if link in queued:
                        continue
                    queued.add(link)
                    if not ctx.scope.matcher.check_url(link, "GET").allowed:
                        out_of_scope += 1
                        continue
                    discovered += 1
                    pending.append(
                        _Pending(
                            url=link,
                            depth=page.depth + 1,
                            discovered_from=page.url,
                        )
                    )
            if len(pending) > config.max_pages * config.max_links_per_page:
                truncated = True
                pending = pending[: config.max_pages * config.max_links_per_page]

        if pending:
            truncated = True

        assets: dict[str, Asset] = {}
        for page in pages:
            asset = _page_asset(page)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        if errors:
            notes.append("one or more requests were blocked by scope")
        if robots_blocked:
            notes.append(f"{robots_blocked} URL(s) were disallowed by robots.txt")
        if failed:
            notes.append(f"{failed} page request(s) failed before a response")
        if truncated:
            notes.append("crawling stopped at the configured page or queue limit")
        if any(robots.unavailable for robots in robots_cache.values()):
            notes.append("robots.txt was unavailable for at least one origin")

        findings: list[Finding] = []
        if pages:
            findings.append(
                _summary_finding(
                    target,
                    pages,
                    discovered=discovered,
                    robots_blocked=robots_blocked,
                    out_of_scope=out_of_scope,
                    sitemaps=len(sitemaps),
                )
            )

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
                "seeds": len(urls),
                "pages": len(pages),
                "discovered": discovered,
                "robots_blocked": robots_blocked,
                "out_of_scope": out_of_scope,
                "sitemaps": len(sitemaps),
                "origins": origin_count,
                "failed": failed,
                "errors": len(errors),
                "truncated": float(truncated),
            },
            notes=tuple(notes),
        )


def _collected(ctx: ExecutionContext, target: str, max_pages: int) -> tuple[list[str], int]:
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
        if asset.normalized in seen or len(selected) >= max_pages:
            continue
        seen.add(asset.normalized)
        selected.append(asset.normalized)
    return selected, url_assets


def _fallback_targets(
    ctx: ExecutionContext,
    target: str,
    config: CrawlConfig,
) -> list[str]:
    schemes = [scheme for scheme in ("https", "http") if scheme in ctx.scope.spec.allow_schemes]
    return [
        f"{scheme}://{authority(host)}/"
        for host in candidate_hosts(ctx, target, config.max_pages)
        for scheme in schemes
    ][: config.max_pages]


async def _load_robots(
    ctx: ExecutionContext,
    origin: str,
    errors: list[ModuleError],
) -> _Robots:
    url = f"{origin}/robots.txt"
    try:
        result = await ctx.http.request("GET", url, max_redirects=1)
    except ScopeViolation as exc:
        errors.append(module_error("active.crawl", exc))
        return _Robots(unavailable=True)
    except ReconForgeError:
        return _Robots(unavailable=True)
    if result.status_code != 200:
        return _Robots()
    text = result.content[:_ROBOTS_SCAN_BYTES].decode("utf-8", errors="replace")
    return _parse_robots(text, ctx.config.http.user_agent)


def _parse_robots(text: str, user_agent: str | None) -> _Robots:
    robots = _Robots()
    product = (user_agent or "reconforge").casefold()
    matching = False
    last_was_agent = False
    for raw in text.splitlines():
        line = _COMMENT_RE.sub("", raw).strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().casefold()
        value = value.strip()
        if key == "user-agent":
            agent = value.casefold()
            selected = agent == "*" or (bool(agent) and agent in product)
            matching = (matching or selected) if last_was_agent else selected
            last_was_agent = True
        else:
            last_was_agent = False
            if key == "sitemap" and value:
                robots.sitemaps.append(value[:_MAX_URL_CHARS])
            elif key in {"allow", "disallow"} and matching and value:
                path = value[:_MAX_URL_CHARS]
                if path.startswith("/"):
                    robots.rules.append(_Rule(path=path, allow=key == "allow"))
    return robots


def _allowed_by_robots(url: str, robots: _Robots) -> bool:
    path = urlsplit(url).path or "/"
    best: _Rule | None = None
    for rule in robots.rules:
        if not path.startswith(rule.path):
            continue
        if (
            best is None
            or len(rule.path) > len(best.path)
            or (len(rule.path) == len(best.path) and rule.allow)
        ):
            best = rule
    return best is None or best.allow


async def _sitemap_seeds(
    ctx: ExecutionContext,
    urls: list[str],
    origin_rules: Callable[[str], Awaitable[_Robots]],
    config: CrawlConfig,
) -> tuple[list[str], list[str], list[ModuleError]]:
    origins = sorted({_origin(url) for url in urls})
    errors: list[ModuleError] = []
    sitemaps: list[str] = []
    seeds: list[str] = []
    seen: set[str] = set()

    for origin in origins:
        if len(sitemaps) >= config.max_sitemaps:
            break
        robots = await origin_rules(origin)
        candidates = list(robots.sitemaps) or [f"{origin}/sitemap.xml"]
        for sitemap in candidates:
            if len(sitemaps) >= config.max_sitemaps:
                break
            try:
                normalized = normalize_url(sitemap)
            except ValidationError:
                continue
            if not ctx.scope.matcher.check_url(normalized, "GET").allowed:
                continue
            sitemaps.append(normalized)
            try:
                result = await ctx.http.request("GET", normalized, max_redirects=1)
            except ScopeViolation as exc:
                errors.append(module_error("active.crawl", exc))
                continue
            except ReconForgeError:
                continue
            if result.status_code != 200:
                continue
            text = result.content[:_SITEMAP_SCAN_BYTES].decode("utf-8", errors="replace")
            for location in _SITEMAP_LOC_RE.findall(text):
                try:
                    candidate = normalize_url(unescape(location))
                except ValidationError:
                    continue
                if candidate in seen:
                    continue
                if not ctx.scope.matcher.check_url(candidate, "GET").allowed:
                    continue
                seen.add(candidate)
                seeds.append(candidate)
    return seeds, sitemaps, errors


def _page(result: HttpResult, item: _Pending, config: CrawlConfig) -> _Page:
    content_type = (result.header("content-type") or "").casefold()
    links: list[str] = []
    if not content_type or "html" in content_type:
        html = result.content[:_HTML_SCAN_BYTES].decode("utf-8", errors="replace")
        links = _links(html, result.url, config)
    try:
        final = normalize_url(result.url)
    except ValidationError:
        final = item.url
    return _Page(
        url=final,
        status_code=result.status_code,
        content_type=content_type,
        depth=item.depth,
        discovered_from=item.discovered_from,
        links=tuple(links),
    )


def _links(html: str, base: str, config: CrawlConfig) -> list[str]:
    selected: list[str] = []
    seen: set[str] = set()
    for raw in _HREF_RE.findall(html):
        if len(selected) >= config.max_links_per_page:
            break
        candidate = urljoin(base, unescape(raw))
        parsed = urlsplit(candidate)
        if parsed.scheme.casefold() not in {"http", "https"}:
            continue
        if parsed.path.casefold().endswith(_SKIP_SUFFIXES):
            continue
        try:
            normalized = normalize_url(candidate)
        except ValidationError:
            continue
        if normalized in seen or normalized == base:
            continue
        seen.add(normalized)
        selected.append(normalized)
    return selected


def _page_asset(page: _Page) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.URL,
            page.url,
            attributes={
                "source": "active.crawl",
                "status_code": page.status_code,
                "content_type": page.content_type,
                "depth": page.depth,
                "discovered_from": page.discovered_from,
                "links": len(page.links),
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    pages: list[_Page],
    *,
    discovered: int,
    robots_blocked: int,
    out_of_scope: int,
    sitemaps: int,
) -> Finding:
    return Finding(
        module="active.crawl",
        type="active.crawl",
        title="In-scope pages crawled",
        description=(
            f"{len(pages)} in-scope page(s) were fetched within the configured "
            "depth and page limits."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "pages": [
                {
                    "url": page.url,
                    "status_code": page.status_code,
                    "depth": page.depth,
                    "links": len(page.links),
                }
                for page in pages
            ],
            "discovered": discovered,
            "robots_blocked": robots_blocked,
            "out_of_scope": out_of_scope,
            "sitemaps": sitemaps,
        },
        tags=("active", "http", "crawl"),
    )


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").casefold()


__all__ = ["ActiveCrawlModule", "CrawlConfig"]
