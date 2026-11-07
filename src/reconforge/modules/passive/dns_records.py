"""Passive DNS record enumeration.

Queries the operator's recursive resolver for the common record types. No
connection is made to the target. Every discovered name and address is stored,
but only in-scope values are marked as queueable.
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
    ip_asset,
    module_error,
    require_dns,
    require_domain,
)
from reconforge.net.dns import SUPPORTED_RDTYPES, DnsRecord

_DEFAULT_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
_HOST_TYPES = frozenset({"CNAME", "MX", "NS", "SOA", "SRV"})
_ADDRESS_TYPES = frozenset({"A", "AAAA"})


@dataclass(frozen=True, slots=True)
class DnsRecordsConfig:
    """Record selection and per-type bound."""

    record_types: tuple[str, ...] = _DEFAULT_TYPES
    max_records_per_type: int = 100

    def __post_init__(self) -> None:
        raw: object = self.record_types
        if isinstance(raw, str):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("record_types must be a list of record types")
        normalized = tuple(
            dict.fromkeys(str(item).strip().upper() for item in raw if str(item).strip())
        )
        if not normalized:
            raise ValueError("record_types must contain at least one record type")
        unsupported = sorted(set(normalized) - SUPPORTED_RDTYPES)
        if unsupported:
            raise ValueError(f"unsupported record types: {', '.join(unsupported)}")
        if not 1 <= self.max_records_per_type <= 1000:
            raise ValueError("max_records_per_type must be between 1 and 1000")
        object.__setattr__(self, "record_types", normalized)


class DnsRecordsModule(BaseModule[DnsRecordsConfig]):
    name = "Passive DNS records"
    slug = "passive.dns"
    description = "Enumerate A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, and SRV records."
    category = ModuleCategory.PASSIVE
    config_type = DnsRecordsConfig
    requires_network = True

    async def run(
        self,
        ctx: ExecutionContext,
        config: DnsRecordsConfig,
    ) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        dns = require_dns(ctx)
        ctx.check_cancelled()

        results = await asyncio.gather(
            *(dns.query(target, rdtype) for rdtype in config.record_types),
            return_exceptions=True,
        )
        for outcome in results:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
        ctx.check_cancelled()

        records: dict[str, tuple[DnsRecord, ...]] = {}
        errors: list[ModuleError] = []
        successes = 0
        truncated = False
        for rdtype, outcome in zip(config.record_types, results, strict=True):
            if isinstance(outcome, BaseException):
                errors.append(module_error(self.slug, outcome))
                continue
            successes += 1
            if len(outcome) > config.max_records_per_type:
                truncated = True
            records[rdtype] = outcome[: config.max_records_per_type]

        if successes == 0 and errors:
            first = next(outcome for outcome in results if isinstance(outcome, BaseException))
            raise NetworkError(
                f"all DNS record queries failed for {target}",
                detail=str(first),
            ) from first

        assets: dict[str, Asset] = {}
        target_asset = host_asset(ctx, target, target, attributes={"record_type": "domain"})
        if target_asset is not None:
            assets[target_asset.dedupe_key] = target_asset

        for rdtype, rows in records.items():
            for record in rows:
                asset: Asset | None = None
                if rdtype in _ADDRESS_TYPES:
                    asset = ip_asset(
                        ctx,
                        record.value,
                        attributes={"record_type": rdtype, "source": self.slug},
                    )
                elif rdtype in _HOST_TYPES:
                    attributes: dict[str, object] = {
                        "record_type": rdtype,
                        "source": self.slug,
                    }
                    if record.priority is not None:
                        attributes["priority"] = record.priority
                    if rdtype == "SRV":
                        attributes["port"] = record.attributes.get("port")
                    asset = host_asset(ctx, target, record.value, attributes=attributes)
                if asset is not None:
                    assets[asset.dedupe_key] = asset

        findings: list[Finding] = [
            Finding(
                module=self.slug,
                type="dns.records",
                title="DNS records enumerated",
                description=f"Passive DNS records for {target} were enumerated.",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "counts": {rdtype: len(rows) for rdtype, rows in records.items()},
                    "record_types": list(config.record_types),
                },
                tags=("dns", "passive"),
            )
        ]

        txt_values = [record.value for record in records.get("TXT", ())]
        if txt_values:
            findings.append(
                Finding(
                    module=self.slug,
                    type="dns.txt",
                    title="TXT records found",
                    description=f"{target} publishes {len(txt_values)} TXT record(s).",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={"records": txt_values[:20]},
                    tags=("dns", "txt"),
                )
            )

        mx_rows = records.get("MX", ())
        if mx_rows:
            findings.append(
                Finding(
                    module=self.slug,
                    type="dns.mx",
                    title="Mail exchangers found",
                    description=f"{target} publishes {len(mx_rows)} MX record(s).",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={
                        "routes": [
                            {"host": row.value, "priority": row.priority} for row in mx_rows[:20]
                        ]
                    },
                    tags=("dns", "mail"),
                )
            )

        caa_rows = records.get("CAA", ())
        if caa_rows:
            findings.append(
                Finding(
                    module=self.slug,
                    type="dns.caa",
                    title="CAA policy published",
                    description=f"{target} restricts certificate issuance with CAA.",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={"records": [row.value for row in caa_rows[:20]]},
                    tags=("dns", "caa"),
                )
            )

        soa_rows = records.get("SOA", ())
        if soa_rows:
            findings.append(
                Finding(
                    module=self.slug,
                    type="dns.soa",
                    title="SOA record found",
                    description=f"{target} publishes an SOA record.",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={
                        "primary": soa_rows[0].value,
                        "serial": soa_rows[0].attributes.get("serial"),
                    },
                    tags=("dns", "soa"),
                )
            )

        notes = ("record counts were truncated to the configured cap",) if truncated else ()
        metrics = {
            "queries": len(config.record_types),
            "records": sum(len(rows) for rows in records.values()),
            "record_types": len(records),
        }
        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics=metrics,
            notes=notes,
        )


__all__ = ["DnsRecordsConfig", "DnsRecordsModule"]
