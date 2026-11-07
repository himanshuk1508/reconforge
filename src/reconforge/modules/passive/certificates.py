"""Certificate Transparency name discovery through crt.sh."""

from __future__ import annotations

from dataclasses import dataclass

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
)
from reconforge.providers.crtsh import CrtshProvider


@dataclass(frozen=True, slots=True)
class CertificateTransparencyConfig:
    max_entries: int = 500
    max_names: int = 1000

    def __post_init__(self) -> None:
        if not 1 <= self.max_entries <= 5000:
            raise ValueError("max_entries must be between 1 and 5000")
        if not 1 <= self.max_names <= 5000:
            raise ValueError("max_names must be between 1 and 5000")


class CertificateTransparencyModule(BaseModule[CertificateTransparencyConfig]):
    name = "Certificate Transparency logs"
    slug = "passive.ct"
    description = "Discover names published in Certificate Transparency via crt.sh."
    category = ModuleCategory.PASSIVE
    config_type = CertificateTransparencyConfig
    requires_network = True

    async def run(
        self,
        ctx: ExecutionContext,
        config: CertificateTransparencyConfig,
    ) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        if ctx.providers is None or not ctx.providers.enabled("crtsh"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="crt.sh provider is unavailable or disabled",
            )

        ctx.check_cancelled()
        provider = CrtshProvider(ctx.providers)
        try:
            entries = await provider.search(target, max_entries=config.max_entries)
        except ProviderRateLimited as exc:
            return ModuleResult.partial(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
                metrics={"entries": 0, "names": 0},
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

        names: set[str] = set()
        for entry in entries:
            for raw_name in entry.names:
                name = _clean_name(raw_name)
                if name is None or name in names:
                    continue
                names.add(name)
                if len(names) >= config.max_names:
                    break
                asset = host_asset(
                    ctx,
                    target,
                    name,
                    attributes={"source": self.slug, "certificate": entry.serial or ""},
                )
                if asset is not None:
                    assets[asset.dedupe_key] = asset
            if len(names) >= config.max_names:
                break

        issuers = sorted({entry.issuer for entry in entries if entry.issuer})
        dates = [entry.not_before for entry in entries if entry.not_before]
        finding = Finding(
            module=self.slug,
            type="ct.certificate_names",
            title="Certificate Transparency names discovered",
            description=(
                f"crt.sh returned {len(entries)} certificate(s) and "
                f"{len(names)} distinct name(s) for {target}."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            asset_key=target,
            evidence={
                "certificates": len(entries),
                "names": len(names),
                "issuers": issuers[:10],
                "earliest_not_before": min(dates) if dates else None,
                "sample_names": sorted(names)[:20],
            },
            tags=("passive", "certificate-transparency"),
        )

        notes = (
            ("name count was truncated to the configured cap",)
            if len(names) >= config.max_names
            else ()
        )
        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=[finding],
            errors=[],
            metrics={"entries": len(entries), "names": len(names)},
            notes=notes,
        )


def _clean_name(value: str) -> str | None:
    name = value.strip().casefold()
    while name.startswith("*."):
        name = name[2:]
    name = name.rstrip(".")
    if not name or "@" in name or " " in name:
        return None
    return name


__all__ = ["CertificateTransparencyConfig", "CertificateTransparencyModule"]
