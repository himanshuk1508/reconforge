"""IP intelligence from a free, keyless geolocation endpoint.

Only globally routable addresses are looked up. Results are explicitly
attributed and cached by the provider transport; geolocation is approximate and
reported with medium confidence.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ProviderRateLimited, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    ip_asset,
    is_global_address,
    module_error,
    require_dns,
    require_target,
    resolve_target_addresses,
)
from reconforge.providers.ipwhois import IpIntelSummary, IpWhoisProvider


@dataclass(frozen=True, slots=True)
class IpIntelConfig:
    """Bound how many addresses are sent to the provider per scan."""

    max_addresses: int = 25

    def __post_init__(self) -> None:
        if not 1 <= self.max_addresses <= 200:
            raise ValueError("max_addresses must be between 1 and 200")


class IpIntelModule(BaseModule[IpIntelConfig]):
    name = "IP intelligence"
    slug = "passive.ipintel"
    description = "Look up country, city, ASN, and organisation for resolved addresses."
    category = ModuleCategory.PASSIVE
    config_type = IpIntelConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: IpIntelConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if ctx.providers is None or not ctx.providers.enabled("ipwhois"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="ipwhois provider is unavailable or disabled",
            )

        dns = require_dns(ctx)
        ctx.check_cancelled()
        lookup = await resolve_target_addresses(
            ctx,
            dns,
            module=self.slug,
            limit=config.max_addresses,
        )
        addresses = [address for address in lookup.addresses if is_global_address(address)]
        skipped = len(lookup.addresses) - len(addresses)
        if not addresses:
            if lookup.errors and not lookup.addresses:
                raise NetworkError(
                    f"could not resolve {target} for IP intelligence",
                    detail="; ".join(error.message for error in lookup.errors[:3]),
                )
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=list(lookup.errors),
                metrics={"addresses": 0},
                notes=("no globally routable addresses were found",),
            )

        ctx.check_cancelled()
        provider = IpWhoisProvider(ctx.providers)
        outcomes = await asyncio.gather(
            *(provider.lookup(address) for address in addresses),
            return_exceptions=True,
        )
        ctx.check_cancelled()

        summaries: list[IpIntelSummary] = []
        errors: list[ModuleError] = list(lookup.errors)
        rate_limited = False
        for outcome in outcomes:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                rate_limited = rate_limited or isinstance(outcome, ProviderRateLimited)
                errors.append(module_error(self.slug, outcome))
            else:
                summaries.append(outcome)

        if not summaries and errors:
            if rate_limited:
                return ModuleResult.partial(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    finished_at=utc_now(),
                    errors=tuple(errors),
                    metrics={"addresses": len(addresses), "lookups": 0},
                    notes=("the provider rate-limited every lookup",),
                )
            return ModuleResult.failed(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=tuple(errors),
            )

        assets: dict[str, Asset] = {}
        findings: list[Finding] = []
        for summary in summaries:
            address_asset = ip_asset(
                ctx,
                summary.ip,
                attributes={
                    "source": self.slug,
                    "country_code": summary.country_code,
                },
            )
            in_scope = address_asset.in_scope if address_asset is not None else False
            if address_asset is not None:
                assets[address_asset.dedupe_key] = address_asset

            if summary.asn:
                asn = _asset(
                    AssetKind.ASN,
                    summary.asn,
                    in_scope=in_scope,
                    attributes={"source": self.slug},
                )
                if asn is not None:
                    assets[asn.dedupe_key] = asn

            for organisation in (summary.organisation, summary.isp):
                if not organisation:
                    continue
                asset = _asset(
                    AssetKind.ORGANIZATION,
                    organisation,
                    in_scope=in_scope,
                    attributes={"source": self.slug, "asn": summary.asn},
                )
                if asset is not None:
                    assets[asset.dedupe_key] = asset

            findings.append(
                Finding(
                    module=self.slug,
                    type="ipintel.geolocation",
                    title="IP intelligence found",
                    description=(
                        f"{summary.ip} is associated with "
                        f"{summary.city or 'an unknown city'}, "
                        f"{summary.country or 'an unknown country'}."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    asset_key=summary.ip,
                    evidence={
                        "continent": summary.continent,
                        "country": summary.country,
                        "country_code": summary.country_code,
                        "region": summary.region,
                        "city": summary.city,
                        "latitude": summary.latitude,
                        "longitude": summary.longitude,
                        "asn": summary.asn,
                        "organisation": summary.organisation,
                        "isp": summary.isp,
                        "domain": summary.domain,
                    },
                    references=("https://ipwho.is/",),
                    tags=("ip", "geolocation", "passive", "third-party"),
                )
            )

        notes: list[str] = []
        if lookup.truncated:
            notes.append("addresses were truncated to the configured cap")
        if skipped:
            notes.append(f"{skipped} non-global address(es) were not sent to the provider")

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
                "addresses": len(addresses),
                "lookups": len(summaries),
                "failures": len(addresses) - len(summaries),
            },
            notes=tuple(notes),
        )


def _asset(
    kind: AssetKind,
    value: str,
    *,
    in_scope: bool,
    attributes: dict[str, object],
) -> Asset | None:
    try:
        return Asset.create(kind, value, in_scope=in_scope, attributes=attributes)
    except ValidationError:
        return None


__all__ = ["IpIntelConfig", "IpIntelModule"]
