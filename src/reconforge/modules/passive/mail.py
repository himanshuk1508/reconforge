"""SPF, DMARC, and DKIM posture from public DNS TXT records.

No email is guessed, contacted, or verified. The module reads records that are
already published for the scanned domain and common DKIM selectors.
"""

from __future__ import annotations

import asyncio
import re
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

_SELECTOR_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DEFAULT_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "dkim")


@dataclass(frozen=True, slots=True)
class MailPostureConfig:
    dkim_selectors: tuple[str, ...] = _DEFAULT_SELECTORS
    max_selectors: int = 20

    def __post_init__(self) -> None:
        if not 1 <= self.max_selectors <= 100:
            raise ValueError("max_selectors must be between 1 and 100")
        raw: object = self.dkim_selectors
        if isinstance(raw, str):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("dkim_selectors must be a list of selectors")
        selectors: list[str] = []
        for item in raw:
            selector = str(item).strip().casefold()
            if not selector:
                continue
            if not _SELECTOR_RE.match(selector):
                raise ValueError(f"invalid DKIM selector: {item!r}")
            selectors.append(selector)
        if not selectors:
            raise ValueError("dkim_selectors must contain at least one valid selector")
        object.__setattr__(
            self,
            "dkim_selectors",
            tuple(dict.fromkeys(selectors))[: self.max_selectors],
        )


class MailPostureModule(BaseModule[MailPostureConfig]):
    name = "Mail authentication posture"
    slug = "passive.mail"
    description = "Analyze published SPF, DMARC, and DKIM records."
    category = ModuleCategory.PASSIVE
    config_type = MailPostureConfig
    requires_network = True

    async def run(
        self,
        ctx: ExecutionContext,
        config: MailPostureConfig,
    ) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        dns = require_dns(ctx)
        ctx.check_cancelled()

        dmarc_name = f"_dmarc.{target}"
        dkim_names = {
            selector: f"{selector}._domainkey.{target}" for selector in config.dkim_selectors
        }
        results = await asyncio.gather(
            dns.query(target, "TXT"),
            dns.query(dmarc_name, "TXT"),
            *(dns.query(name, "TXT") for name in dkim_names.values()),
            return_exceptions=True,
        )
        for outcome in results:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
        ctx.check_cancelled()

        errors: list[ModuleError] = []
        apex_txt = _extract_txt(results[0], self.slug, errors)
        dmarc_txt = _extract_txt(results[1], self.slug, errors)
        dkim_txt: dict[str, tuple[DnsRecord, ...]] = {}
        for selector, outcome in zip(config.dkim_selectors, results[2:], strict=True):
            dkim_txt[selector] = _extract_txt(outcome, self.slug, errors)

        if len(errors) == len(results) and errors:
            raise NetworkError(
                f"all mail record queries failed for {target}",
                detail=errors[0].message,
            )

        assets: list[Asset] = []
        target_asset = host_asset(ctx, target, target, attributes={"record_type": "domain"})
        if target_asset is not None:
            assets.append(target_asset)

        findings: list[Finding] = []
        spf_values = [
            record.value for record in apex_txt if record.value.casefold().startswith("v=spf1")
        ]
        findings.append(_spf_finding(target, spf_values))
        findings.append(_dmarc_finding(target, dmarc_txt))
        for selector, records in dkim_txt.items():
            finding = _dkim_finding(target, selector, records)
            if finding is not None:
                findings.append(finding)

        dkim_found = sum(
            1
            for records in dkim_txt.values()
            if any(record.value.casefold().startswith("v=dkim1") for record in records)
        )
        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=assets,
            findings=findings,
            errors=errors,
            metrics={
                "queries": 2 + len(config.dkim_selectors),
                "spf_records": len(spf_values),
                "dmarc_records": len(dmarc_txt),
                "dkim_selectors_found": dkim_found,
            },
        )


def _extract_txt(
    outcome: tuple[DnsRecord, ...] | BaseException,
    module: str,
    errors: list[ModuleError],
) -> tuple[DnsRecord, ...]:
    if isinstance(outcome, BaseException):
        errors.append(module_error(module, outcome))
        return ()
    return outcome


def _spf_finding(target: str, records: list[str]) -> Finding:
    if not records:
        return Finding(
            module="passive.mail",
            type="mail.spf",
            title="SPF record is missing",
            description=f"{target} does not publish an SPF record.",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            asset_key=target,
            evidence={"present": False},
            tags=("dns", "mail", "spf"),
        )

    record = records[0]
    terms = record.split()
    qualifier = _spf_all_qualifier(terms)
    severity = Severity.MEDIUM if qualifier == "+" else Severity.INFO
    if qualifier in {"?", "-"}:
        severity = Severity.LOW if qualifier == "?" else Severity.INFO
    return Finding(
        module="passive.mail",
        type="mail.spf",
        title="SPF record published",
        description=f"{target} publishes an SPF record with a '{qualifier}all' policy.",
        severity=severity,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "present": True,
            "record": record,
            "all_qualifier": qualifier,
            "include_count": sum(1 for term in terms if term.casefold().startswith("include:")),
            "redirect": next(
                (
                    term.split("=", 1)[1]
                    for term in terms
                    if term.casefold().startswith("redirect=")
                ),
                None,
            ),
            "ip_mechanisms": sum(
                1 for term in terms if term.casefold().startswith(("ip4:", "ip6:"))
            ),
        },
        tags=("dns", "mail", "spf"),
    )


def _spf_all_qualifier(terms: list[str]) -> str:
    for term in terms:
        lowered = term.casefold()
        if lowered == "all":
            return "+"
        if lowered in {"+all", "-all", "~all", "?all"}:
            return lowered[0]
    return "none"


def _dmarc_finding(target: str, records: tuple[DnsRecord, ...]) -> Finding:
    values = [record.value for record in records if record.value.casefold().startswith("v=dmarc1")]
    if not values:
        return Finding(
            module="passive.mail",
            type="mail.dmarc",
            title="DMARC record is missing",
            description=f"{target} does not publish a DMARC policy.",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            asset_key=target,
            evidence={"present": False, "name": f"_dmarc.{target}"},
            tags=("dns", "mail", "dmarc"),
        )

    tags = _tag_values(values[0])
    policy = tags.get("p", "none").casefold()
    severity = Severity.LOW if policy == "none" else Severity.INFO
    return Finding(
        module="passive.mail",
        type="mail.dmarc",
        title="DMARC policy published",
        description=f"{target} publishes DMARC with policy '{policy}'.",
        severity=severity,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "present": True,
            "record": values[0],
            "policy": policy,
            "subdomain_policy": tags.get("sp"),
            "percentage": tags.get("pct"),
            "alignment_dkim": tags.get("adkim"),
            "alignment_spf": tags.get("aspf"),
            "report_uris": _split_values(tags.get("rua")),
        },
        tags=("dns", "mail", "dmarc"),
    )


def _dkim_finding(
    target: str,
    selector: str,
    records: tuple[DnsRecord, ...],
) -> Finding | None:
    values = [
        record.value
        for record in records
        if record.value.casefold().startswith("v=dkim1") or "p=" in record.value.casefold()
    ]
    if not values:
        return None
    tags = _tag_values(values[0])
    revoked = not bool(tags.get("p", "").strip())
    return Finding(
        module="passive.mail",
        type="mail.dkim",
        title="DKIM key revoked" if revoked else "DKIM key published",
        description=(
            f"DKIM selector '{selector}' for {target} is published but revoked."
            if revoked
            else f"DKIM selector '{selector}' for {target} publishes a public key."
        ),
        severity=Severity.MEDIUM if revoked else Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "selector": selector,
            "name": f"{selector}._domainkey.{target}",
            "revoked": revoked,
            "key_type": tags.get("k", "rsa"),
            "hash_algorithms": _split_values(tags.get("h")),
        },
        tags=("dns", "mail", "dkim"),
    )


def _tag_values(record: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for part in record.split(";"):
        key, separator, value = part.partition("=")
        if not separator:
            continue
        name = key.strip().casefold()
        if name:
            values.setdefault(name, value.strip())
    return values


def _split_values(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(":") if item.strip()][:20]


__all__ = ["MailPostureConfig", "MailPostureModule"]
