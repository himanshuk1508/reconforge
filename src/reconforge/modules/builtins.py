"""The built-in module catalogue.

Importing this module is deliberately side-effect free. The registry imports it
lazily so ``reconforge.modules`` never has to import the engine or CLI.
"""

from __future__ import annotations

from typing import Any

from reconforge.modules.active.crawl import ActiveCrawlModule
from reconforge.modules.active.headers import ActiveHeadersModule
from reconforge.modules.active.http import ActiveHttpModule
from reconforge.modules.active.methods import ActiveMethodsModule
from reconforge.modules.active.ports import ActivePortsModule
from reconforge.modules.active.screenshots import ActiveScreenshotsModule
from reconforge.modules.active.services import ActiveServicesModule
from reconforge.modules.active.tech import ActiveTechModule
from reconforge.modules.active.tls import ActiveTlsModule
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz.api import FuzzApiModule
from reconforge.modules.fuzz.backups import FuzzBackupsModule
from reconforge.modules.fuzz.discovery import FuzzDiscoveryModule
from reconforge.modules.fuzz.graphql import FuzzGraphqlModule
from reconforge.modules.fuzz.javascript import FuzzJavaScriptModule
from reconforge.modules.fuzz.params import FuzzParamsModule
from reconforge.modules.fuzz.recursive import FuzzRecursiveModule
from reconforge.modules.fuzz.vhosts import FuzzVhostsModule
from reconforge.modules.osint.buckets import BucketIntelModule
from reconforge.modules.osint.cloud import CloudIntelModule
from reconforge.modules.osint.company import CompanyIntelModule
from reconforge.modules.osint.documents import DocumentMetadataModule
from reconforge.modules.osint.github import GitHubIntelModule
from reconforge.modules.osint.historical import HistoricalIntelModule
from reconforge.modules.passive.asn import AsnLookupModule
from reconforge.modules.passive.certificates import CertificateTransparencyModule
from reconforge.modules.passive.dns_records import DnsRecordsModule
from reconforge.modules.passive.dnssec import DnssecModule
from reconforge.modules.passive.emails import EmailDiscoveryModule
from reconforge.modules.passive.ip_intel import IpIntelModule
from reconforge.modules.passive.mail import MailPostureModule
from reconforge.modules.passive.ptr import ReverseDnsModule
from reconforge.modules.passive.rdap import RdapModule
from reconforge.modules.passive.tech import TechIntelModule
from reconforge.modules.passive.wayback import WaybackModule
from reconforge.modules.subdomains.alive import AliveCheckModule
from reconforge.modules.subdomains.bruteforce import BruteForceModule
from reconforge.modules.subdomains.merge import SubdomainMergeModule
from reconforge.modules.subdomains.passive import PassiveSubdomainsModule
from reconforge.modules.vuln.config import ConfigAnalysisModule
from reconforge.modules.vuln.cve import VulnCveModule
from reconforge.modules.vuln.nuclei import NucleiModule

BUILTIN_MODULES: tuple[type[BaseModule[Any]], ...] = (
    ActiveCrawlModule,
    ActiveHeadersModule,
    ActiveHttpModule,
    ActiveMethodsModule,
    ActivePortsModule,
    ActiveScreenshotsModule,
    ActiveServicesModule,
    ActiveTechModule,
    ActiveTlsModule,
    AsnLookupModule,
    CertificateTransparencyModule,
    DnsRecordsModule,
    DnssecModule,
    EmailDiscoveryModule,
    FuzzApiModule,
    FuzzBackupsModule,
    FuzzDiscoveryModule,
    FuzzGraphqlModule,
    FuzzJavaScriptModule,
    FuzzParamsModule,
    FuzzRecursiveModule,
    FuzzVhostsModule,
    GitHubIntelModule,
    IpIntelModule,
    MailPostureModule,
    ReverseDnsModule,
    RdapModule,
    TechIntelModule,
    WaybackModule,
    AliveCheckModule,
    BruteForceModule,
    PassiveSubdomainsModule,
    SubdomainMergeModule,
    VulnCveModule,
    ConfigAnalysisModule,
    NucleiModule,
    CloudIntelModule,
    BucketIntelModule,
    DocumentMetadataModule,
    CompanyIntelModule,
    HistoricalIntelModule,
)

__all__ = ["BUILTIN_MODULES"]
