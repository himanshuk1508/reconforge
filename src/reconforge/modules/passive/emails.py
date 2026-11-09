"""Email discovery from published DNS data.

Sources are limited to what the domain already publishes through DNS: DMARC
aggregate/forensic reporting URIs, e-mail addresses embedded in TXT records, and
the SOA responsible-mailbox convention. Addresses are only kept when they belong
to the target domain or one of its subdomains, so vendor report mailboxes are not
harvested.

SOA-derived addresses are a convention, not a guarantee: they are stored with
low confidence and labelled as such.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_email
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_dns,
    require_domain,
    scope_allows_host,
)
from reconforge.net.dns import DnsRecord

_EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_ROLE_ACCOUNTS = frozenset(
    {
        "abuse",
        "admin",
        "billing",
        "dmarc",
        "dns",
        "hostmaster",
        "noc",
        "postmaster",
        "privacy",
        "security",
        "soc",
        "tls",
        "webmaster",
    }
)
_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


@dataclass(frozen=True, slots=True)
class EmailDiscoveryConfig:
    """Source selection and output bounds."""

    max_emails: int = 50
    include_soa: bool = True
    include_txt: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_emails <= 500:
            raise ValueError("max_emails must be between 1 and 500")
        if not isinstance(self.include_soa, bool):
            raise ValueError("include_soa must be a boolean")
        if not isinstance(self.include_txt, bool):
            raise ValueError("include_txt must be a boolean")


@dataclass(slots=True)
class _Candidate:
    sources: set[str] = field(default_factory=set)
    confidence: Confidence = Confidence.LOW


class EmailDiscoveryModule(BaseModule[EmailDiscoveryConfig]):
    name = "Public email discovery"
    slug = "passive.emails"
    description = "Extract published security and contact mailboxes from DNS records."
    category = ModuleCategory.PASSIVE
    config_type = EmailDiscoveryConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: EmailDiscoveryConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        dns = require_dns(ctx)
        ctx.check_cancelled()

        queries: list[tuple[str, str, str]] = [
            ("txt", target, "TXT"),
            ("dmarc", f"_dmarc.{target}", "TXT"),
        ]
        if config.include_soa:
            queries.append(("soa", target, "SOA"))

        outcomes = await asyncio.gather(
            *(dns.query(name, rdtype) for _, name, rdtype in queries),
            return_exceptions=True,
        )
        ctx.check_cancelled()

        records: dict[str, tuple[DnsRecord, ...]] = {}
        errors: list[ModuleError] = []
        for (source, _, _), outcome in zip(queries, outcomes, strict=True):
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                errors.append(module_error(self.slug, outcome))
                continue
            records[source] = outcome

        if not records and errors:
            raise NetworkError(
                f"all email discovery queries failed for {target}",
                detail="; ".join(error.message for error in errors[:3]),
            )

        candidates: dict[str, _Candidate] = {}

        def add(value: str, source: str, confidence: Confidence) -> None:
            try:
                email = normalize_email(value)
            except ValidationError:
                return
            domain = email.rpartition("@")[2]
            if domain != target and not domain.endswith(f".{target}"):
                return
            candidate = candidates.setdefault(email, _Candidate())
            candidate.sources.add(source)
            if _CONFIDENCE_RANK[confidence] > _CONFIDENCE_RANK[candidate.confidence]:
                candidate.confidence = confidence

        for record in records.get("dmarc", ()):
            if not record.value.casefold().startswith("v=dmarc1"):
                continue
            for match in _EMAIL_PATTERN.finditer(record.value):
                add(match.group(0), "dmarc", Confidence.HIGH)

        if config.include_txt:
            for record in records.get("txt", ()):
                for match in _EMAIL_PATTERN.finditer(record.value):
                    add(match.group(0), "txt", Confidence.MEDIUM)

        if config.include_soa:
            for record in records.get("soa", ()):
                address = _soa_mailbox(record)
                if address is not None:
                    add(address, "soa", Confidence.LOW)

        emails = dict(list(candidates.items())[: config.max_emails])
        truncated = len(candidates) > config.max_emails

        assets: dict[str, Asset] = {}
        for email, candidate in emails.items():
            attributes: dict[str, object] = {
                "source": self.slug,
                "sources": sorted(candidate.sources),
                "confidence": candidate.confidence.value,
                "role_account": email.rpartition("@")[0] in _ROLE_ACCOUNTS,
            }
            try:
                asset = Asset.create(
                    AssetKind.EMAIL,
                    email,
                    in_scope=scope_allows_host(ctx, email.rpartition("@")[2]),
                    attributes=attributes,
                )
            except ValidationError:
                continue
            assets[asset.dedupe_key] = asset

        role_accounts = [email for email in emails if email.rpartition("@")[0] in _ROLE_ACCOUNTS]
        findings: list[Finding] = []
        if emails:
            findings.append(
                Finding(
                    module=self.slug,
                    type="email.discovered",
                    title="Published email addresses found",
                    description=(
                        f"{len(emails)} target-owned email address(es) were found in "
                        f"DNS records for {target}."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={
                        "emails": [
                            {
                                "email": email,
                                "sources": sorted(candidate.sources),
                                "confidence": candidate.confidence.value,
                            }
                            for email, candidate in list(emails.items())[:20]
                        ]
                    },
                    tags=("email", "dns", "passive"),
                )
            )
        if role_accounts:
            findings.append(
                Finding(
                    module=self.slug,
                    type="email.role_accounts",
                    title="Role mailboxes are published",
                    description=(
                        f"{len(role_accounts)} operational mailbox(es) are published "
                        "in DNS records."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    asset_key=target,
                    evidence={"emails": role_accounts[:20]},
                    tags=("email", "role-account", "passive"),
                )
            )

        notes: list[str] = []
        if truncated:
            notes.append("emails were truncated to the configured cap")
        if not emails:
            notes.append("no target-owned email addresses were published in DNS")
        if config.include_soa and any(
            _soa_mailbox(record) is not None for record in records.get("soa", ())
        ):
            notes.append("SOA-derived mailboxes are a convention, not a verified mailbox")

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
                "emails": len(emails),
                "role_accounts": len(role_accounts),
                "queries": len(queries),
            },
            notes=tuple(notes),
        )


def _soa_mailbox(record: DnsRecord) -> str | None:
    """Convert an SOA RNAME such as ``hostmaster.example.com`` to an address."""

    rname = record.attributes.get("rname")
    if not isinstance(rname, str) or not rname:
        return None
    local, separator, domain = rname.partition(".")
    if not separator or not local or not domain:
        return None
    return f"{local}@{domain}"


__all__ = ["EmailDiscoveryConfig", "EmailDiscoveryModule"]
