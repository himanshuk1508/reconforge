"""Historical URL discovery through the Wayback Machine.

The module reads the public CDX index; it never contacts the target. Archived
URLs and the hosts they mention are stored, with scope marked on every asset so
out-of-scope values are visible but cannot be queued by later phases.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ProviderRateLimited
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    host_asset,
    module_error,
    require_domain,
    url_asset,
)
from reconforge.providers.wayback import WaybackProvider

_SENSITIVE_SUFFIXES = (
    ".bak",
    ".backup",
    ".config",
    ".env",
    ".git",
    ".log",
    ".old",
    ".orig",
    ".sql",
    ".swp",
    ".tar.gz",
    ".zip",
)


@dataclass(frozen=True, slots=True)
class WaybackConfig:
    """CDX pagination and result bounds."""

    max_urls: int = 1000
    max_pages: int = 5
    page_size: int = 200

    def __post_init__(self) -> None:
        if not 1 <= self.max_urls <= 5000:
            raise ValueError("max_urls must be between 1 and 5000")
        if not 1 <= self.max_pages <= 20:
            raise ValueError("max_pages must be between 1 and 20")
        if not 1 <= self.page_size <= 1000:
            raise ValueError("page_size must be between 1 and 1000")


class WaybackModule(BaseModule[WaybackConfig]):
    name = "Wayback Machine"
    slug = "passive.wayback"
    description = "Discover historical URLs from the Internet Archive CDX index."
    category = ModuleCategory.PASSIVE
    config_type = WaybackConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: WaybackConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        if ctx.providers is None or not ctx.providers.enabled("wayback"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="wayback provider is unavailable or disabled",
            )

        ctx.check_cancelled()
        provider = WaybackProvider(ctx.providers)
        try:
            entries = await provider.search(
                target,
                page_size=config.page_size,
                max_pages=config.max_pages,
                max_urls=config.max_urls,
            )
        except ProviderRateLimited as exc:
            return ModuleResult.partial(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
                metrics={"urls": 0, "hosts": 0},
            )
        except ProviderError as exc:
            return ModuleResult.failed(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
            )
        ctx.check_cancelled()

        assets: dict[str, Asset] = {}
        target_asset = host_asset(ctx, target, target, attributes={"record_type": "domain"})
        if target_asset is not None:
            assets[target_asset.dedupe_key] = target_asset

        urls: dict[str, str] = {}
        hosts: set[str] = set()
        sensitive: list[str] = []
        for entry in entries:
            asset = url_asset(
                ctx,
                entry.url,
                attributes={
                    "source": self.slug,
                    "timestamp": entry.timestamp,
                    "status_code": entry.status_code,
                    "mimetype": entry.mimetype,
                },
            )
            if asset is None or asset.normalized in urls:
                continue
            urls[asset.normalized] = entry.url
            assets[asset.dedupe_key] = asset

            hostname = urlsplit(asset.normalized).hostname
            if hostname and hostname not in hosts:
                hosts.add(hostname)
                host_entry = host_asset(
                    ctx,
                    target,
                    hostname,
                    attributes={"source": self.slug, "record_type": "archived_host"},
                )
                if host_entry is not None:
                    assets[host_entry.dedupe_key] = host_entry

            if asset.normalized.casefold().endswith(_SENSITIVE_SUFFIXES):
                sensitive.append(asset.normalized)
            if len(urls) >= config.max_urls:
                break

        findings = [
            Finding(
                module=self.slug,
                type="wayback.archived_urls",
                title="Historical URLs discovered",
                description=(
                    f"The Internet Archive returned {len(urls)} distinct URL(s) "
                    f"for {target} across {len(hosts)} host(s)."
                ),
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "urls": len(urls),
                    "hosts": sorted(hosts)[:50],
                    "sample_urls": sorted(urls)[:20],
                },
                references=("https://web.archive.org/",),
                tags=("passive", "wayback", "historical"),
            )
        ]
        if sensitive:
            findings.append(
                Finding(
                    module=self.slug,
                    type="wayback.sensitive_path",
                    title="Archived sensitive-looking paths",
                    description=(
                        f"{len(sensitive)} archived URL(s) for {target} end in a "
                        "commonly sensitive file extension."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    asset_key=target,
                    evidence={"paths": sorted(sensitive)[:50]},
                    references=("https://web.archive.org/",),
                    tags=("passive", "wayback", "sensitive-path"),
                )
            )

        truncated = len(urls) >= config.max_urls
        notes = ("URL count was truncated to the configured cap",) if truncated else ()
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
                "archived_records": len(entries),
                "urls": len(urls),
                "hosts": len(hosts),
                "sensitive_paths": len(sensitive),
            },
            notes=notes,
        )


__all__ = ["WaybackConfig", "WaybackModule"]
