"""Reverse DNS and PTR correlation.

The module resolves the target to addresses with the operator's recursive
resolver, asks the resolver for PTR names, and optionally confirms each name by
forward-resolving it. No packet is sent to the target itself.
"""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    host_asset,
    ip_asset,
    module_error,
    require_dns,
    require_target,
    resolve_target_addresses,
)
from reconforge.net.dns import DnsQuery, DnsRecord

_MAX_EVIDENCE_PAIRS = 50


@dataclass(frozen=True, slots=True)
class ReverseDnsConfig:
    """Bounds for address count, names per address, and forward confirmation."""

    max_addresses: int = 100
    max_names_per_address: int = 10
    forward_confirm: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_addresses <= 1000:
            raise ValueError("max_addresses must be between 1 and 1000")
        if not 1 <= self.max_names_per_address <= 50:
            raise ValueError("max_names_per_address must be between 1 and 50")
        if not isinstance(self.forward_confirm, bool):
            raise ValueError("forward_confirm must be a boolean")


class ReverseDnsModule(BaseModule[ReverseDnsConfig]):
    name = "Reverse DNS"
    slug = "passive.ptr"
    description = "Correlate resolved addresses with PTR names and confirm them forward."
    category = ModuleCategory.PASSIVE
    config_type = ReverseDnsConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: ReverseDnsConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        dns = require_dns(ctx)
        ctx.check_cancelled()

        lookup = await resolve_target_addresses(
            ctx,
            dns,
            module=self.slug,
            limit=config.max_addresses,
        )
        if not lookup.addresses:
            if lookup.errors:
                raise NetworkError(
                    f"could not resolve {target} for reverse DNS",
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
                errors=[],
                metrics={"addresses": 0, "names": 0},
                notes=("the target resolved to no addresses",),
            )

        ctx.check_cancelled()
        reverse_pairs = [
            (address, ipaddress.ip_address(address).reverse_pointer) for address in lookup.addresses
        ]
        outcomes = await asyncio.gather(
            *(dns.query(reverse_name, "PTR") for _, reverse_name in reverse_pairs),
            return_exceptions=True,
        )
        ctx.check_cancelled()

        errors: list[ModuleError] = list(lookup.errors)
        names_by_address: dict[str, list[str]] = {}
        failures = 0
        for (address, _), outcome in zip(reverse_pairs, outcomes, strict=True):
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                failures += 1
                errors.append(module_error(self.slug, outcome))
                continue
            names_by_address[address] = _ptr_names(outcome, config.max_names_per_address)

        if reverse_pairs and failures == len(reverse_pairs):
            raise NetworkError(
                f"all reverse DNS queries failed for {target}",
                detail="; ".join(error.message for error in errors[-3:]),
            )

        forward: dict[str, set[str] | None] = {}
        if config.forward_confirm:
            forward = await _forward_names(
                dns,
                sorted({name for names in names_by_address.values() for name in names}),
            )
        ctx.check_cancelled()

        assets: dict[str, Asset] = {}
        pairs: list[dict[str, object]] = []
        pairs_confirmed = 0
        pairs_unconfirmed = 0
        for address in lookup.addresses:
            asset = ip_asset(
                ctx,
                address,
                attributes={"source": self.slug, "record_type": "ptr"},
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset

            for name in names_by_address.get(address, []):
                forward_addresses = forward.get(name)
                confirmed = None if forward_addresses is None else address in forward_addresses
                host = host_asset(
                    ctx,
                    target,
                    name,
                    attributes={
                        "source": self.slug,
                        "record_type": "ptr",
                        "address": address,
                        "forward_confirmed": confirmed,
                    },
                )
                if host is not None:
                    assets[host.dedupe_key] = host
                if confirmed is True:
                    pairs_confirmed += 1
                elif confirmed is False:
                    pairs_unconfirmed += 1
                if len(pairs) < _MAX_EVIDENCE_PAIRS:
                    pairs.append(
                        {
                            "address": address,
                            "name": name,
                            "forward_confirmed": confirmed,
                        }
                    )
        name_count = sum(len(names) for names in names_by_address.values())
        findings = [
            Finding(
                module=self.slug,
                type="ptr.reverse_dns",
                title="Reverse DNS names resolved",
                description=(
                    f"{name_count} PTR name(s) were returned for "
                    f"{len(lookup.addresses)} address(es) of {target}."
                ),
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "pairs": pairs,
                    "confirmed": pairs_confirmed,
                    "unconfirmed": pairs_unconfirmed,
                },
                tags=("dns", "passive", "ptr"),
            )
        ]

        notes: list[str] = []
        if lookup.truncated:
            notes.append("addresses were truncated to the configured cap")
        if config.forward_confirm and pairs_unconfirmed:
            notes.append("some PTR names did not forward-confirm to their address")
        if not name_count:
            notes.append("no PTR names were published for the resolved addresses")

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
                "addresses": len(lookup.addresses),
                "names": name_count,
                "confirmed": pairs_confirmed,
                "unconfirmed": pairs_unconfirmed,
            },
            notes=tuple(notes),
        )


def _ptr_names(records: tuple[DnsRecord, ...], limit: int) -> list[str]:
    names = [record.value for record in records if record.rdtype == "PTR" and record.value]
    return list(dict.fromkeys(names))[:limit]


async def _forward_names(
    dns: DnsQuery,
    names: list[str],
) -> dict[str, set[str] | None]:
    """Return the forward addresses for each name, or ``None`` on failure."""

    async def forward(name: str) -> tuple[str, set[str] | None]:
        outcomes = await asyncio.gather(
            dns.query(name, "A"),
            dns.query(name, "AAAA"),
            return_exceptions=True,
        )
        addresses: set[str] = set()
        failures = 0
        for outcome in outcomes:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                failures += 1
                continue
            addresses.update(record.value for record in outcome if record.value)
        if failures == len(outcomes) and not addresses:
            return name, None
        return name, addresses

    results = await asyncio.gather(*(forward(name) for name in names))
    return dict(results)


__all__ = ["ReverseDnsConfig", "ReverseDnsModule"]
