"""DNSSEC posture from public DNS records.

This module reports whether a zone publishes DS and DNSKEY records. It does not
perform full chain validation, which requires a local trust anchor.
"""

from __future__ import annotations

import asyncio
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
    module_error,
    require_dns,
    require_domain,
)
from reconforge.net.dns import DnsRecord

_ALGORITHMS = {
    5: "RSASHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}


@dataclass(frozen=True, slots=True)
class DnssecConfig:
    max_records: int = 50

    def __post_init__(self) -> None:
        if not 1 <= self.max_records <= 200:
            raise ValueError("max_records must be between 1 and 200")


class DnssecModule(BaseModule[DnssecConfig]):
    name = "DNSSEC posture"
    slug = "passive.dnssec"
    description = "Report published DS and DNSKEY records without full validation."
    category = ModuleCategory.PASSIVE
    config_type = DnssecConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: DnssecConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        dns = require_dns(ctx)
        ctx.check_cancelled()

        results = await asyncio.gather(
            dns.query(target, "DS"),
            dns.query(target, "DNSKEY"),
            return_exceptions=True,
        )
        for outcome in results:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
        ctx.check_cancelled()

        errors: list[ModuleError] = []
        parsed: dict[str, tuple[DnsRecord, ...]] = {}
        for rdtype, outcome in zip(("DS", "DNSKEY"), results, strict=True):
            if isinstance(outcome, BaseException):
                errors.append(module_error(self.slug, outcome))
            else:
                parsed[rdtype] = outcome[: config.max_records]

        if len(parsed) == 0 and errors:
            first = next(outcome for outcome in results if isinstance(outcome, BaseException))
            raise NetworkError(
                f"DNSSEC lookups failed for {target}",
                detail=str(first),
            ) from first

        ds_records = parsed.get("DS", ())
        dnskey_records = parsed.get("DNSKEY", ())
        algorithms = sorted(
            {
                algorithm
                for record in (*ds_records, *dnskey_records)
                if (algorithm := _int_attribute(record, "algorithm")) > 0
            }
        )
        assets: list[Asset] = []
        target_asset = host_asset(ctx, target, target, attributes={"record_type": "domain"})
        if target_asset is not None:
            assets.append(target_asset)

        signed = bool(ds_records) and bool(dnskey_records)
        if ds_records and not dnskey_records:
            summary = "a DS record exists but no DNSKEY was returned"
        elif dnskey_records and not ds_records:
            summary = "DNSKEY records exist but no DS record was returned"
        elif signed:
            summary = "DS and DNSKEY records are both published"
        else:
            summary = "no DS or DNSKEY records were returned"

        finding = Finding(
            module=self.slug,
            type="dns.dnssec",
            title="DNSSEC records published" if signed else "DNSSEC is not fully published",
            description=f"DNSSEC posture for {target}: {summary}.",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            asset_key=target,
            evidence={
                "ds_records": len(ds_records),
                "dnskey_records": len(dnskey_records),
                "algorithms": [
                    {"id": algorithm, "name": _ALGORITHMS.get(algorithm, "unknown")}
                    for algorithm in algorithms
                ],
                "ds_key_tags": [_int_attribute(record, "key_tag") for record in ds_records],
                "dnskey_flags": [_int_attribute(record, "flags") for record in dnskey_records],
            },
            tags=("dns", "dnssec"),
        )

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=assets,
            findings=[finding],
            errors=errors,
            metrics={
                "queries": 2,
                "ds_records": len(ds_records),
                "dnskey_records": len(dnskey_records),
            },
        )


def _int_attribute(record: DnsRecord, name: str) -> int:
    value = record.attributes.get(name, 0)
    return value if isinstance(value, int) else 0


__all__ = ["DnssecConfig", "DnssecModule"]
