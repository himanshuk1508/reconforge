"""Optional screenshot collection for authorized targets via Playwright.

The module consumes the `url` assets emitted by `active.http`, asks the scan
context's browser interface to capture a PNG screenshot for each in-scope URL,
and emits `document` assets whose attributes carry the base64-encoded image,
dimensions, and byte count.

When Playwright or browser binaries are not installed, or when `browser.enabled`
is false, the module degrades cleanly and skips with an informative note.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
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
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.scope.models import ip_literal

_MAX_SHOT_BYTES = 5 * 1024 * 1024  # 5 MiB hard limit per PNG
_MAX_TOTAL_BYTES = 20 * 1024 * 1024  # 20 MiB of PNG data stored per run


@dataclass(frozen=True, slots=True)
class ScreenshotConfig:
    """Bounds for URL selection, browser dimensions, and timeouts."""

    max_urls: int = 10
    concurrency: int = 2
    timeout_s: float = 10.0
    width: int = 1280
    height: int = 720
    wait_for_load: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_urls <= 100:
            raise ValueError("max_urls must be between 1 and 100")
        if not 1 <= self.concurrency <= 10:
            raise ValueError("concurrency must be between 1 and 10")
        if not 1.0 <= self.timeout_s <= 60.0:
            raise ValueError("timeout_s must be between 1 and 60")
        if not 320 <= self.width <= 3840:
            raise ValueError("width must be between 320 and 3840")
        if not 240 <= self.height <= 2160:
            raise ValueError("height must be between 240 and 2160")
        if not isinstance(self.wait_for_load, bool):
            raise ValueError("wait_for_load must be a boolean")


@dataclass(frozen=True, slots=True)
class _Shot:
    url: str
    png_bytes: bytes
    width: int
    height: int


class ActiveScreenshotsModule(BaseModule[ScreenshotConfig]):
    name = "Screenshot collection"
    slug = "active.screenshots"
    description = "Capture headless browser screenshots of in-scope web targets."
    category = ModuleCategory.ACTIVE
    config_type = ScreenshotConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.http",)

    async def run(self, ctx: ExecutionContext, config: ScreenshotConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)

        urls, url_assets = _collected(ctx, target, config.max_urls)
        if not urls:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none are in-scope web URLs to capture",
                )
            urls = _fallback_targets(ctx, target, config)
            if not urls:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web target was available to capture",
                )
            notes = ["no URL assets were available; probing hosts directly"]
        else:
            notes = ["capturing screenshots for URLs collected by active.http"]

        ctx.check_cancelled()
        semaphore = asyncio.Semaphore(config.concurrency)
        errors: list[ModuleError] = []
        failed = 0

        async def capture(url: str) -> _Shot | None:
            nonlocal failed
            async with semaphore:
                ctx.check_cancelled()
                if not ctx.scope.matcher.check_url(url, "GET").allowed:
                    errors.append(
                        module_error(
                            self.slug,
                            ScopeViolation(f"{url} is not in scope for screenshot", target=url),
                        )
                    )
                    return None
                try:
                    data = await ctx.browser.screenshot(
                        url,
                        timeout_s=config.timeout_s,
                        width=config.width,
                        height=config.height,
                        wait_for_load=config.wait_for_load,
                    )
                except ReconForgeError as exc:
                    errors.append(module_error(self.slug, exc))
                    return None
                except Exception as exc:  # pragma: no cover - browser dependent
                    ctx.logger.debug("screenshot failed for %s: %s", url, exc)
                    failed += 1
                    return None
                if not data or len(data) > _MAX_SHOT_BYTES:
                    failed += 1
                    return None
                return _Shot(url=url, png_bytes=data, width=config.width, height=config.height)

        outcomes = await asyncio.gather(*(capture(url) for url in urls))
        captured = [shot for shot in outcomes if shot is not None]

        budget = _MAX_TOTAL_BYTES
        kept: list[_Shot] = []
        for shot in captured:
            if len(shot.png_bytes) > budget:
                continue
            budget -= len(shot.png_bytes)
            kept.append(shot)
        over_budget = len(captured) - len(kept)
        captured = kept

        if not captured and not errors and failed == len(urls):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "browser engine is not available or failed to render targets; "
                    'ensure Playwright is installed via pip install -e ".[browser]"'
                ),
            )

        assets: dict[str, Asset] = {}
        for shot in captured:
            asset = _document_asset(shot)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        if errors:
            notes.append("one or more screenshot targets were blocked by scope")
        if failed:
            notes.append(f"{failed} screenshot attempt(s) failed or timed out")
        if over_budget:
            notes.append(f"{over_budget} screenshot(s) exceeded the run storage budget")

        findings: list[Finding] = []
        if captured:
            findings.append(_summary_finding(target, captured))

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
                "urls": len(urls),
                "captured": len(captured),
                "failed": failed,
                "errors": len(errors),
            },
            notes=tuple(notes),
        )


def _collected(ctx: ExecutionContext, target: str, max_urls: int) -> tuple[list[str], int]:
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
    config: ScreenshotConfig,
) -> list[str]:
    schemes = [scheme for scheme in ("https", "http") if scheme in ctx.scope.spec.allow_schemes]
    return [
        f"{scheme}://{authority(host)}/"
        for host in candidate_hosts(ctx, target, config.max_urls)
        for scheme in schemes
    ][: config.max_urls]


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").casefold()


def _document_asset(shot: _Shot) -> Asset | None:
    encoded = base64.b64encode(shot.png_bytes).decode("ascii")
    try:
        return Asset.create(
            AssetKind.DOCUMENT,
            shot.url,
            attributes={
                "source": "active.screenshots",
                "content_type": "image/png",
                "width": shot.width,
                "height": shot.height,
                "bytes": len(shot.png_bytes),
                "data_base64": f"data:image/png;base64,{encoded}",
            },
        )
    except ValidationError:
        return None


def _summary_finding(target: str, captured: list[_Shot]) -> Finding:
    return Finding(
        module="active.screenshots",
        type="active.screenshots",
        title="Web screenshots captured",
        description=f"{len(captured)} screenshot(s) were successfully captured.",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "screenshots": [
                {
                    "url": shot.url,
                    "width": shot.width,
                    "height": shot.height,
                    "bytes": len(shot.png_bytes),
                }
                for shot in captured
            ]
        },
        tags=("active", "http", "screenshot"),
    )


__all__ = ["ActiveScreenshotsModule", "ScreenshotConfig"]
