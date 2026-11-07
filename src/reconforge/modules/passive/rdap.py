"""Domain registration data through RDAP.

RDAP is queried through IANA's public bootstrap, so the module does not need an
API key. The response is reduced to registration facts and nameserver hostnames;
registrant contact details are deliberately not stored.
"""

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
from reconforge.providers.rdap import RdapProvider


@dataclass(frozen=True, slots=True)
class RdapConfig:
    """Bound the number of nameserver assets kept per registration."""

    max_nameservers: int = 100

    def __post_init__(self) -> None:
        if not 1 <= self.max_nameservers <= 500:
            raise ValueError("max_nameservers must be between 1 and 500")


class RdapModule(BaseModule[RdapConfig]):
    name = "RDAP registration"
    slug = "passive.rdap"
    description = "Read domain registration status, registrar, events, and nameservers."
    category = ModuleCategory.PASSIVE
    config_type = RdapConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: RdapConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        if ctx.providers is None or not ctx.providers.enabled("rdap"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="rdap provider is unavailable or disabled",
            )

        ctx.check_cancelled()
        provider = RdapProvider(ctx.providers)
        try:
            summary = await provider.lookup(target)
        except ProviderRateLimited as exc:
            return ModuleResult.partial(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
                metrics={"nameservers": 0, "statuses": 0},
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

        nameservers = summary.nameservers[: config.max_nameservers]
        for nameserver in nameservers:
            asset = host_asset(
                ctx,
                target,
                nameserver,
                attributes={"source": self.slug, "record_type": "nameserver"},
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset

        findings = [
            Finding(
                module=self.slug,
                type="rdap.registration",
                title="Domain registration data resolved",
                description=(
                    f"RDAP returned registration data for {target}"
                    + (f" from {summary.registrar}." if summary.registrar else ".")
                ),
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "handle": summary.handle,
                    "registrar": summary.registrar,
                    "statuses": list(summary.statuses),
                    "events": dict(summary.events),
                    "nameservers": list(nameservers),
                    "dnssec_signed": summary.dnssec_signed,
                },
                references=("https://www.icann.org/rdap",),
                tags=("passive", "rdap", "registration"),
            )
        ]

        hold_statuses = [
            status
            for status in summary.statuses
            if status.casefold() in {"client hold", "server hold", "clienthold", "serverhold"}
        ]
        if hold_statuses:
            findings.append(
                Finding(
                    module=self.slug,
                    type="rdap.registration_hold",
                    title="Domain is on registration hold",
                    description=f"{target} is currently held by the registration system.",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={"statuses": hold_statuses},
                    tags=("passive", "rdap", "registration"),
                )
            )

        events = dict(summary.events)
        notes: list[str] = []
        expiry = _event_year(events.get("expiration"))
        if expiry is not None:
            remaining = expiry - utc_now().year
            if remaining <= 1:
                notes.append("registration expires within one year")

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
                "nameservers": len(nameservers),
                "statuses": len(summary.statuses),
                "events": len(events),
            },
            notes=tuple(notes),
        )


def _event_year(value: str | None) -> int | None:
    """Return the four-digit year from an RDAP event timestamp, if present."""

    if not value or len(value) < 4:
        return None
    candidate = value[:4]
    if not candidate.isdigit():
        return None
    return int(candidate)


__all__ = ["RdapConfig", "RdapModule"]
