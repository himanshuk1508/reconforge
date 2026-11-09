"""Passive technology intelligence from public DNS data.

NS, MX, TXT, and CNAME records are matched against a bundled signature table.
The target is never contacted: header, HTML, and path fingerprinting belongs to
the active phase, not here. Every detection names the record that produced it.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_domain
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_dns,
    require_domain,
)
from reconforge.net.dns import DnsRecord

# (source, case-insensitive token, display name, category, confidence)
_SIGNATURES: tuple[tuple[str, str, str, str, Confidence], ...] = (
    ("ns", "awsdns", "Amazon Route 53", "dns", Confidence.HIGH),
    ("ns", "cloudflare.com", "Cloudflare DNS", "dns", Confidence.HIGH),
    ("ns", "azure-dns", "Microsoft Azure DNS", "dns", Confidence.HIGH),
    ("ns", "googledomains.com", "Google Cloud DNS", "dns", Confidence.HIGH),
    ("ns", "ns-cloud-", "Google Cloud DNS", "dns", Confidence.HIGH),
    ("ns", "dnsmadeeasy.com", "DNS Made Easy", "dns", Confidence.HIGH),
    ("ns", "ultradns", "UltraDNS", "dns", Confidence.HIGH),
    ("ns", "nsone.net", "NS1", "dns", Confidence.HIGH),
    ("ns", "digitalocean.com", "DigitalOcean", "dns", Confidence.HIGH),
    ("ns", "linode.com", "Akamai Connected Cloud", "dns", Confidence.HIGH),
    ("ns", "hetzner.com", "Hetzner", "dns", Confidence.HIGH),
    ("ns", "domaincontrol.com", "GoDaddy", "dns", Confidence.HIGH),
    ("ns", "registrar-servers.com", "Namecheap", "dns", Confidence.HIGH),
    ("ns", "yandex.net", "Yandex DNS", "dns", Confidence.HIGH),
    ("ns", "dnspod.net", "DNSPod", "dns", Confidence.HIGH),
    ("ns", "alidns.com", "Alibaba Cloud DNS", "dns", Confidence.HIGH),
    ("ns", "dynect.net", "Oracle Dyn", "dns", Confidence.HIGH),
    ("ns", "gandi.net", "Gandi", "dns", Confidence.HIGH),
    ("ns", "wixdns.net", "Wix", "dns", Confidence.HIGH),
    ("ns", "squarespacedns.com", "Squarespace", "dns", Confidence.HIGH),
    ("ns", "wordpress.com", "WordPress.com", "dns", Confidence.HIGH),
    ("ns", "hostgator.com", "HostGator", "dns", Confidence.HIGH),
    ("mx", "google.com", "Google Workspace", "mail", Confidence.HIGH),
    ("mx", "googlemail.com", "Google Workspace", "mail", Confidence.HIGH),
    ("mx", "outlook.com", "Microsoft 365", "mail", Confidence.HIGH),
    ("mx", "pphosted.com", "Proofpoint", "mail", Confidence.HIGH),
    ("mx", "proofpoint.com", "Proofpoint", "mail", Confidence.HIGH),
    ("mx", "mimecast.com", "Mimecast", "mail", Confidence.HIGH),
    ("mx", "barracudanetworks.com", "Barracuda", "mail", Confidence.HIGH),
    ("mx", "messagingengine.com", "Fastmail", "mail", Confidence.HIGH),
    ("mx", "zoho.com", "Zoho Mail", "mail", Confidence.HIGH),
    ("mx", "yandex.net", "Yandex Mail", "mail", Confidence.HIGH),
    ("mx", ".qq.com", "Tencent Exmail", "mail", Confidence.HIGH),
    ("mx", "secureserver.net", "GoDaddy Email", "mail", Confidence.HIGH),
    ("mx", "mailgun.org", "Mailgun", "mail", Confidence.HIGH),
    ("mx", "sendgrid.net", "SendGrid", "mail", Confidence.HIGH),
    ("mx", "amazonses.com", "Amazon SES", "mail", Confidence.HIGH),
    ("mx", "icloud.com", "Apple iCloud Mail", "mail", Confidence.HIGH),
    ("mx", "larksuite.com", "Lark Mail", "mail", Confidence.HIGH),
    ("mx", "feishu.cn", "Lark Mail", "mail", Confidence.HIGH),
    ("txt", "google-site-verification", "Google", "verification", Confidence.HIGH),
    ("txt", "ms=ms", "Microsoft 365", "verification", Confidence.HIGH),
    ("txt", "atlassian-domain-verification", "Atlassian", "verification", Confidence.HIGH),
    ("txt", "facebook-domain-verification", "Meta", "verification", Confidence.HIGH),
    ("txt", "shopify-site-verification", "Shopify", "verification", Confidence.HIGH),
    ("txt", "docusign", "DocuSign", "verification", Confidence.HIGH),
    ("txt", "zoom-site-verification", "Zoom", "verification", Confidence.HIGH),
    ("txt", "slack-domain-verification", "Slack", "verification", Confidence.HIGH),
    ("txt", "adobe-idp-site-verification", "Adobe", "verification", Confidence.HIGH),
    ("txt", "apple-domain-verification", "Apple", "verification", Confidence.HIGH),
    ("txt", "cisco-ci-verification", "Cisco", "verification", Confidence.HIGH),
    ("txt", "webexdomainverification", "Cisco Webex", "verification", Confidence.HIGH),
    ("txt", "dropbox-domain-verification", "Dropbox", "verification", Confidence.HIGH),
    ("txt", "stripe-verification", "Stripe", "verification", Confidence.HIGH),
    ("txt", "teamviewer", "TeamViewer", "verification", Confidence.HIGH),
    ("txt", "logmein-verification", "GoTo", "verification", Confidence.HIGH),
    ("txt", "onetrust", "OneTrust", "verification", Confidence.HIGH),
    ("txt", "salesforce", "Salesforce", "verification", Confidence.HIGH),
    ("txt", "workday", "Workday", "verification", Confidence.HIGH),
    ("txt", "knowbe4-site-verification", "KnowBe4", "verification", Confidence.HIGH),
    ("txt", "statuspage-verification", "Statuspage", "verification", Confidence.HIGH),
    ("txt", "globalsign-domain-verification", "GlobalSign", "verification", Confidence.HIGH),
    ("cname", "herokuapp.com", "Heroku", "hosting", Confidence.HIGH),
    ("cname", "herokudns.com", "Heroku", "hosting", Confidence.HIGH),
    ("cname", "cloudfront.net", "Amazon CloudFront", "cdn", Confidence.HIGH),
    ("cname", "azurewebsites.net", "Microsoft Azure", "hosting", Confidence.HIGH),
    ("cname", "azurefd.net", "Microsoft Azure Front Door", "cdn", Confidence.HIGH),
    ("cname", "trafficmanager.net", "Microsoft Azure Traffic Manager", "dns", Confidence.HIGH),
    ("cname", "cloudapp.azure.com", "Microsoft Azure", "hosting", Confidence.HIGH),
    ("cname", "azureedge.net", "Microsoft Azure CDN", "cdn", Confidence.HIGH),
    ("cname", "azurestaticapps.net", "Azure Static Web Apps", "hosting", Confidence.HIGH),
    ("cname", "github.io", "GitHub Pages", "hosting", Confidence.HIGH),
    ("cname", "gitlab.io", "GitLab Pages", "hosting", Confidence.HIGH),
    ("cname", "bitbucket.io", "Bitbucket", "hosting", Confidence.HIGH),
    ("cname", "netlify.app", "Netlify", "hosting", Confidence.HIGH),
    ("cname", "netlify.com", "Netlify", "hosting", Confidence.HIGH),
    ("cname", "vercel.app", "Vercel", "hosting", Confidence.HIGH),
    ("cname", "vercel-dns.com", "Vercel", "hosting", Confidence.HIGH),
    ("cname", ".now.sh", "Vercel", "hosting", Confidence.HIGH),
    ("cname", "fastly.net", "Fastly", "cdn", Confidence.HIGH),
    ("cname", "akamaiedge.net", "Akamai", "cdn", Confidence.HIGH),
    ("cname", "akamai.net", "Akamai", "cdn", Confidence.HIGH),
    ("cname", "wpengine.com", "WP Engine", "hosting", Confidence.HIGH),
    ("cname", "squarespace.com", "Squarespace", "hosting", Confidence.HIGH),
    ("cname", "wixsite.com", "Wix", "hosting", Confidence.HIGH),
    ("cname", "myshopify.com", "Shopify", "saas", Confidence.HIGH),
    ("cname", "zendesk.com", "Zendesk", "saas", Confidence.HIGH),
    ("cname", "freshdesk.com", "Freshdesk", "saas", Confidence.HIGH),
    ("cname", "statuspage.io", "Statuspage", "saas", Confidence.HIGH),
    ("cname", "salesforce.com", "Salesforce", "saas", Confidence.HIGH),
    ("cname", "force.com", "Salesforce", "saas", Confidence.HIGH),
    ("cname", "service-now.com", "ServiceNow", "saas", Confidence.HIGH),
    ("cname", "atlassian.net", "Atlassian Cloud", "saas", Confidence.HIGH),
    ("cname", "readthedocs.io", "Read the Docs", "hosting", Confidence.HIGH),
    ("cname", "pages.dev", "Cloudflare Pages", "hosting", Confidence.HIGH),
    ("cname", "onrender.com", "Render", "hosting", Confidence.HIGH),
    ("cname", "fly.dev", "Fly.io", "hosting", Confidence.HIGH),
    ("cname", "ghs.googlehosted.com", "Google Workspace", "saas", Confidence.HIGH),
    ("cname", "googlehosted.com", "Google Workspace", "saas", Confidence.HIGH),
    ("cname", "pantheonsite.io", "Pantheon", "hosting", Confidence.HIGH),
    ("cname", "kinsta.com", "Kinsta", "hosting", Confidence.HIGH),
    ("cname", "ngrok.io", "ngrok", "tunnel", Confidence.HIGH),
    ("cname", "ngrok-free.app", "ngrok", "tunnel", Confidence.HIGH),
    ("cname", "surge.sh", "Surge", "hosting", Confidence.HIGH),
    ("cname", "hubspot.net", "HubSpot", "saas", Confidence.HIGH),
    ("cname", "hs-sites.com", "HubSpot", "saas", Confidence.HIGH),
    ("cname", "webflow.io", "Webflow", "hosting", Confidence.HIGH),
    ("cname", "bubbleapps.io", "Bubble", "hosting", Confidence.HIGH),
)


@dataclass(slots=True)
class _Detection:
    category: str
    confidence: Confidence
    sources: set[str] = field(default_factory=set)
    matches: set[str] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class TechIntelConfig:
    """Names to probe for CNAME fingerprints and an output bound."""

    probe_names: tuple[str, ...] = ("www",)
    max_technologies: int = 100

    def __post_init__(self) -> None:
        raw: object = self.probe_names
        if isinstance(raw, str):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("probe_names must be a list of DNS names")
        normalized: list[str] = []
        for item in raw:
            candidate = str(item).strip()
            if not candidate:
                continue
            try:
                normalized.append(normalize_domain(candidate))
            except ValidationError as exc:
                raise ValueError(f"invalid probe name: {candidate!r}") from exc
        if not 1 <= self.max_technologies <= 500:
            raise ValueError("max_technologies must be between 1 and 500")
        object.__setattr__(self, "probe_names", tuple(dict.fromkeys(normalized)))


class TechIntelModule(BaseModule[TechIntelConfig]):
    name = "Passive technology intelligence"
    slug = "passive.tech"
    description = "Fingerprint DNS, mail, and hosting providers from public records."
    category = ModuleCategory.PASSIVE
    config_type = TechIntelConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: TechIntelConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        dns = require_dns(ctx)

        queries: list[tuple[str, str, str]] = [
            ("ns", target, "NS"),
            ("mx", target, "MX"),
            ("txt", target, "TXT"),
            ("cname", target, "CNAME"),
        ]
        for probe in config.probe_names:
            queries.append(("cname", f"{probe}.{target}", "CNAME"))

        ctx.check_cancelled()
        outcomes = await asyncio.gather(
            *(dns.query(name, rdtype) for _, name, rdtype in queries),
            return_exceptions=True,
        )
        ctx.check_cancelled()

        records: list[tuple[str, str, DnsRecord]] = []
        errors: list[ModuleError] = []
        successful = 0
        for (source, name, _), outcome in zip(queries, outcomes, strict=True):
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                errors.append(module_error(self.slug, outcome))
                continue
            successful += 1
            records.extend((source, name, record) for record in outcome)

        if successful == 0 and errors:
            raise NetworkError(
                f"all technology intelligence queries failed for {target}",
                detail="; ".join(error.message for error in errors[:3]),
            )

        detections: dict[str, _Detection] = {}
        for source, name, record in records:
            value = record.value.casefold()
            if not value:
                continue
            for sig_source, token, display, category, confidence in _SIGNATURES:
                if sig_source != source or token not in value:
                    continue
                detection = detections.setdefault(
                    display,
                    _Detection(category=category, confidence=confidence),
                )
                detection.sources.add(source)
                detection.matches.add(f"{name} {record.rdtype} {record.value}".strip())

        selected = dict(list(detections.items())[: config.max_technologies])
        truncated = len(detections) > config.max_technologies

        assets: dict[str, Asset] = {}
        for display, detection in selected.items():
            try:
                asset = Asset.create(
                    AssetKind.TECHNOLOGY,
                    display,
                    attributes={
                        "source": self.slug,
                        "category": detection.category,
                        "sources": sorted(detection.sources),
                        "matches": sorted(detection.matches),
                        "confidence": detection.confidence.value,
                    },
                )
            except ValidationError:
                continue
            assets[asset.dedupe_key] = asset

        findings: list[Finding] = []
        if selected:
            findings.append(
                Finding(
                    module=self.slug,
                    type="tech.detected",
                    title="Technologies inferred from public DNS data",
                    description=(
                        f"{len(selected)} technology signature(s) were matched in "
                        f"public DNS records for {target}."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    asset_key=target,
                    evidence={
                        "technologies": [
                            {
                                "name": display,
                                "category": detection.category,
                                "sources": sorted(detection.sources),
                                "confidence": detection.confidence.value,
                            }
                            for display, detection in selected.items()
                        ],
                        "records": len(records),
                    },
                    tags=("technology", "dns", "passive"),
                )
            )

        notes: list[str] = []
        if truncated:
            notes.append("technologies were truncated to the configured cap")
        if not selected:
            notes.append("no public DNS signature matched a known technology")
        notes.append("results are inferences from DNS data, not active fingerprinting")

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
                "technologies": len(selected),
                "records": len(records),
                "queries": len(queries),
            },
            notes=tuple(notes),
        )


__all__ = ["TechIntelConfig", "TechIntelModule"]
