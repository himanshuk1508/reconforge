"""Behavior of the passive reconnaissance modules against fake sources."""

from __future__ import annotations

import logging
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ProviderError, ProviderRateLimited
from reconforge.models.enums import AssetKind, ModuleStatus, Severity
from reconforge.modules.passive import certificates, dns_records, dnssec, mail, rdap, wayback
from reconforge.modules.passive.certificates import CertificateTransparencyConfig
from reconforge.modules.passive.dns_records import DnsRecordsConfig
from reconforge.modules.passive.dnssec import DnssecConfig
from reconforge.modules.passive.mail import MailPostureConfig
from reconforge.modules.passive.rdap import RdapConfig
from reconforge.modules.passive.wayback import WaybackConfig
from reconforge.net.client import ScopedHttpClient
from reconforge.net.dns import DnsRecord
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.crtsh import CertificateEntry
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.rdap import RdapSummary
from reconforge.providers.runtime import ProviderRuntime
from reconforge.providers.wayback import ArchivedUrl
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


class FakeDns:
    def __init__(
        self,
        answers: dict[tuple[str, str], object] | None = None,
        errors: dict[tuple[str, str], BaseException] | None = None,
    ) -> None:
        self.answers = answers or {}
        self.errors = errors or {}
        self.calls: list[tuple[str, str]] = []

    async def query(self, name: str, rdtype: str, *, lifetime: float | None = None):
        self.calls.append((name, rdtype))
        error = self.errors.get((name, rdtype))
        if error is not None:
            raise error
        return self.answers.get((name, rdtype), ())


def _context(
    *,
    target: str = "example.com",
    dns: FakeDns | None = None,
    providers: ProviderRuntime | None = None,
    domains: tuple[str, ...] = ("example.com",),
) -> ExecutionContext:
    guard, resolver = make_guard(make_scope(domains=domains))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.passive"),
        target=target,
        dns=dns or FakeDns(),
        providers=providers,
    )


def _providers(*, disabled: tuple[str, ...] = ()) -> ProviderRuntime:
    settings = {
        name: ProviderConfig(enabled=name not in disabled) for name in ("crtsh", "wayback", "rdap")
    }
    return ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings=settings,
    )


def _record(rdtype: str, value: str, *, priority: int | None = None, **attributes):
    return DnsRecord(rdtype, value, priority=priority, attributes=attributes)


# -- passive.dns ----------------------------------------------------------


async def test_dns_records_module_stores_in_and_out_of_scope_assets() -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (_record("A", "93.184.216.34"),),
            ("example.com", "MX"): (_record("MX", "mail.example.com", priority=10),),
            ("example.com", "CNAME"): (_record("CNAME", "www.example.com"),),
            ("example.com", "TXT"): (_record("TXT", "v=spf1 -all"),),
            ("example.com", "SOA"): (_record("SOA", "ns1.example.com", serial=2024010101),),
            ("example.com", "CAA"): (_record("CAA", "issue:letsencrypt.org"),),
        }
    )
    ctx = _context(dns=dns)
    module = dns_records.DnsRecordsModule()

    result = await module.run(
        ctx,
        DnsRecordsConfig(record_types=("A", "AAAA", "MX", "CNAME", "TXT", "SOA", "CAA")),
    )

    assert result.status is ModuleStatus.OK
    by_kind = {asset.kind: asset for asset in result.assets}
    assert by_kind[AssetKind.DOMAIN].value == "example.com"
    assert by_kind[AssetKind.IP].value == "93.184.216.34"
    assert by_kind[AssetKind.IP].in_scope is True
    assert by_kind[AssetKind.SUBDOMAIN].in_scope is True
    assert any(asset.value == "mail.example.com" for asset in result.assets)
    assert any(asset.value == "www.example.com" for asset in result.assets)
    assert any(asset.value == "ns1.example.com" for asset in result.assets)

    finding_types = {finding.type for finding in result.findings}
    assert {"dns.records", "dns.txt", "dns.mx", "dns.soa", "dns.caa"} <= finding_types
    assert result.metrics["record_types"] == 7


async def test_dns_records_module_returns_partial_when_one_query_fails() -> None:
    dns = FakeDns(
        {("example.com", "A"): (_record("A", "93.184.216.34"),)},
        {("example.com", "TXT"): NetworkError("resolver failure")},
    )
    result = await dns_records.DnsRecordsModule().run(
        _context(dns=dns),
        DnsRecordsConfig(record_types=("A", "TXT")),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert len(result.errors) == 1
    assert result.errors[0].code == "network.error"
    assert result.assets


async def test_dns_records_module_raises_when_every_query_fails() -> None:
    dns = FakeDns(errors={("example.com", "A"): NetworkError("down")})
    with pytest.raises(NetworkError, match="all DNS record queries failed"):
        await dns_records.DnsRecordsModule().run(
            _context(dns=dns), DnsRecordsConfig(record_types=("A",))
        )


def test_dns_records_config_rejects_bad_values() -> None:
    with pytest.raises(ValueError, match="unsupported record types"):
        DnsRecordsConfig(record_types=("MADEUP",))
    with pytest.raises(ValueError, match="max_records_per_type"):
        DnsRecordsConfig(max_records_per_type=0)


# -- passive.dnssec -------------------------------------------------------


async def test_dnssec_module_reports_published_algorithms() -> None:
    dns = FakeDns(
        {
            ("example.com", "DS"): (
                _record("DS", "digest", key_tag=1234, algorithm=13, digest_type=2),
            ),
            ("example.com", "DNSKEY"): (
                _record("DNSKEY", "key", flags=257, protocol=3, algorithm=13),
            ),
        }
    )
    result = await dnssec.DnssecModule().run(_context(dns=dns), DnssecConfig())

    assert result.status is ModuleStatus.OK
    finding = result.findings[0]
    assert finding.title == "DNSSEC records published"
    assert finding.evidence["algorithms"] == [{"id": 13, "name": "ECDSAP256SHA256"}]
    assert finding.evidence["ds_key_tags"] == [1234]
    assert finding.evidence["dnskey_flags"] == [257]


async def test_dnssec_module_reports_missing_records_without_failing() -> None:
    result = await dnssec.DnssecModule().run(_context(dns=FakeDns()), DnssecConfig())
    assert result.status is ModuleStatus.OK
    assert result.findings[0].title == "DNSSEC is not fully published"
    assert result.metrics["ds_records"] == 0


async def test_dnssec_module_partial_and_total_failure() -> None:
    partial_dns = FakeDns(
        {("example.com", "DS"): (_record("DS", "digest", algorithm=8),)},
        {("example.com", "DNSKEY"): NetworkError("no key")},
    )
    partial = await dnssec.DnssecModule().run(_context(dns=partial_dns), DnssecConfig())
    assert partial.status is ModuleStatus.PARTIAL
    assert len(partial.errors) == 1

    failing_dns = FakeDns(
        errors={
            ("example.com", "DS"): NetworkError("down"),
            ("example.com", "DNSKEY"): NetworkError("down"),
        }
    )
    with pytest.raises(NetworkError, match="DNSSEC lookups failed"):
        await dnssec.DnssecModule().run(_context(dns=failing_dns), DnssecConfig())


def test_dnssec_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_records"):
        DnssecConfig(max_records=0)


# -- passive.mail ---------------------------------------------------------


async def test_mail_module_extracts_spf_dmarc_and_dkim() -> None:
    dmarc_name = "_dmarc.example.com"
    dkim_name = "default._domainkey.example.com"
    dns = FakeDns(
        {
            ("example.com", "TXT"): (_record("TXT", "v=spf1 include:_spf.example.com -all"),),
            (dmarc_name, "TXT"): (
                _record(
                    "TXT",
                    "v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.com",
                ),
            ),
            (dkim_name, "TXT"): (_record("TXT", "v=DKIM1; k=rsa; h=sha256; p=abc"),),
        }
    )
    result = await mail.MailPostureModule().run(
        _context(dns=dns), MailPostureConfig(dkim_selectors=("default",))
    )

    assert result.status is ModuleStatus.OK
    findings = {finding.type: finding for finding in result.findings}
    assert findings["mail.spf"].evidence["all_qualifier"] == "-"
    assert findings["mail.dmarc"].evidence["policy"] == "reject"
    assert findings["mail.dkim"].evidence["selector"] == "default"
    assert findings["mail.dkim"].evidence["revoked"] is False
    assert result.metrics["spf_records"] == 1


async def test_mail_module_flags_missing_records_as_low_severity() -> None:
    result = await mail.MailPostureModule().run(
        _context(dns=FakeDns()), MailPostureConfig(dkim_selectors=("default",))
    )
    findings = {finding.type: finding for finding in result.findings}
    assert findings["mail.spf"].severity is Severity.LOW
    assert findings["mail.dmarc"].severity is Severity.LOW
    assert "mail.dkim" not in findings


async def test_mail_module_flags_a_revoked_dkim_key() -> None:
    dkim_name = "default._domainkey.example.com"
    dns = FakeDns({(dkim_name, "TXT"): (_record("TXT", "v=DKIM1; p="),)})
    result = await mail.MailPostureModule().run(
        _context(dns=dns), MailPostureConfig(dkim_selectors=("default",))
    )
    dkim_finding = next(finding for finding in result.findings if finding.type == "mail.dkim")
    assert dkim_finding.evidence["revoked"] is True
    assert dkim_finding.severity is Severity.MEDIUM


async def test_mail_module_raises_when_every_query_fails() -> None:
    dns = FakeDns(
        errors={
            ("example.com", "TXT"): NetworkError("down"),
            ("_dmarc.example.com", "TXT"): NetworkError("down"),
            ("default._domainkey.example.com", "TXT"): NetworkError("down"),
        }
    )
    with pytest.raises(NetworkError, match="all mail record queries failed"):
        await mail.MailPostureModule().run(
            _context(dns=dns), MailPostureConfig(dkim_selectors=("default",))
        )


def test_mail_config_validates_selectors() -> None:
    with pytest.raises(ValueError, match="invalid DKIM selector"):
        MailPostureConfig(dkim_selectors=("bad selector",))
    with pytest.raises(ValueError, match="at least one"):
        MailPostureConfig(dkim_selectors=())
    with pytest.raises(ValueError, match="max_selectors"):
        MailPostureConfig(max_selectors=0)


# -- passive.ct -----------------------------------------------------------


def _ct_entry(**overrides) -> CertificateEntry:
    values = {
        "common_name": "www.example.com",
        "names": (
            "www.example.com",
            "example.com",
            "*.api.example.com",
            "unrelated.example.net",
        ),
        "issuer": "C=US, O=Let's Encrypt, CN=R3",
        "not_before": "2024-01-01T00:00:00",
        "not_after": "2024-04-01T00:00:00",
        "serial": "1001",
    }
    values.update(overrides)
    return CertificateEntry(**values)


def _patch_search(monkeypatch, module, name: str, outcome) -> None:
    class Fake:
        def __init__(self, runtime) -> None:
            self.runtime = runtime

        async def search(self, domain: str, **kwargs) -> object:
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        async def lookup(self, domain: str) -> object:
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

    monkeypatch.setattr(module, name, Fake)


async def test_ct_module_normalizes_names_and_marks_scope(monkeypatch) -> None:
    _patch_search(monkeypatch, certificates, "CrtshProvider", (_ct_entry(),))
    result = await certificates.CertificateTransparencyModule().run(
        _context(providers=_providers()), CertificateTransparencyConfig()
    )

    assert result.status is ModuleStatus.OK
    values = {asset.value: asset for asset in result.assets}
    assert values["www.example.com"].kind is AssetKind.SUBDOMAIN
    assert values["api.example.com"].kind is AssetKind.SUBDOMAIN
    assert values["unrelated.example.net"].in_scope is False
    assert result.findings[0].type == "ct.certificate_names"
    assert result.findings[0].evidence["certificates"] == 1


async def test_ct_module_skips_when_provider_is_disabled(monkeypatch) -> None:
    _patch_search(monkeypatch, certificates, "CrtshProvider", ())
    result = await certificates.CertificateTransparencyModule().run(
        _context(providers=_providers(disabled=("crtsh",))),
        CertificateTransparencyConfig(),
    )
    assert result.status is ModuleStatus.SKIPPED


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ProviderRateLimited("slow down"), ModuleStatus.PARTIAL),
        (ProviderError("broken"), ModuleStatus.ERROR),
    ],
)
async def test_ct_module_handles_provider_failures(monkeypatch, error, status) -> None:
    _patch_search(monkeypatch, certificates, "CrtshProvider", error)
    result = await certificates.CertificateTransparencyModule().run(
        _context(providers=_providers()), CertificateTransparencyConfig()
    )
    assert result.status is status
    assert result.errors


def test_ct_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_entries"):
        CertificateTransparencyConfig(max_entries=0)
    with pytest.raises(ValueError, match="max_names"):
        CertificateTransparencyConfig(max_names=0)


# -- passive.wayback ------------------------------------------------------


def _archived(url: str, **overrides) -> ArchivedUrl:
    values = {
        "url": url,
        "timestamp": "20240101000000",
        "status_code": "200",
        "mimetype": "text/html",
    }
    values.update(overrides)
    return ArchivedUrl(**values)


async def test_wayback_module_creates_url_and_host_assets(monkeypatch) -> None:
    entries = (
        _archived("https://www.example.com/login?next=%2Fhome"),
        _archived("https://www.example.com/.env", mimetype="text/plain"),
        _archived("https://unrelated.example.net/app.js"),
    )
    _patch_search(monkeypatch, wayback, "WaybackProvider", entries)
    result = await wayback.WaybackModule().run(_context(providers=_providers()), WaybackConfig())

    assert result.status is ModuleStatus.OK
    urls = {asset.value for asset in result.assets if asset.kind is AssetKind.URL}
    assert urls == {
        "https://www.example.com/login?next=%2Fhome",
        "https://www.example.com/.env",
        "https://unrelated.example.net/app.js",
    }
    hosts = {
        asset.value: asset
        for asset in result.assets
        if asset.kind in {AssetKind.SUBDOMAIN, AssetKind.HOST}
    }
    assert set(hosts) == {"www.example.com", "unrelated.example.net"}
    assert hosts["www.example.com"].in_scope is True
    assert hosts["unrelated.example.net"].in_scope is False

    finding_types = {finding.type for finding in result.findings}
    assert "wayback.sensitive_path" in finding_types
    assert result.metrics["urls"] == 3
    assert result.metrics["hosts"] == 2


async def test_wayback_module_skips_when_provider_is_disabled(monkeypatch) -> None:
    _patch_search(monkeypatch, wayback, "WaybackProvider", ())
    result = await wayback.WaybackModule().run(
        _context(providers=_providers(disabled=("wayback",))), WaybackConfig()
    )
    assert result.status is ModuleStatus.SKIPPED


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ProviderRateLimited("slow down"), ModuleStatus.PARTIAL),
        (ProviderError("broken"), ModuleStatus.ERROR),
    ],
)
async def test_wayback_module_handles_provider_failures(monkeypatch, error, status) -> None:
    _patch_search(monkeypatch, wayback, "WaybackProvider", error)
    result = await wayback.WaybackModule().run(_context(providers=_providers()), WaybackConfig())
    assert result.status is status
    assert result.errors


def test_wayback_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_urls"):
        WaybackConfig(max_urls=0)
    with pytest.raises(ValueError, match="page_size"):
        WaybackConfig(page_size=0)


# -- passive.rdap ---------------------------------------------------------


def _summary(**overrides) -> RdapSummary:
    values = {
        "handle": "EXAMPLE.COM",
        "statuses": ("client transfer prohibited",),
        "registrar": "Example Registrar, Inc.",
        "events": {"registration": "1995-08-14T04:00:00Z", "expiration": "2030-08-13T04:00:00Z"},
        "nameservers": ("ns1.example.com", "ns2.example.com"),
        "dnssec_signed": True,
    }
    values.update(overrides)
    return RdapSummary(**values)


async def test_rdap_module_creates_nameserver_assets_and_findings(monkeypatch) -> None:
    _patch_search(monkeypatch, rdap, "RdapProvider", _summary())
    result = await rdap.RdapModule().run(_context(providers=_providers()), RdapConfig())

    assert result.status is ModuleStatus.OK
    values = {asset.value for asset in result.assets}
    assert {"example.com", "ns1.example.com", "ns2.example.com"} <= values
    assert all(asset.in_scope for asset in result.assets if asset.value.endswith("example.com"))
    finding = result.findings[0]
    assert finding.type == "rdap.registration"
    assert finding.evidence["registrar"] == "Example Registrar, Inc."
    assert finding.evidence["dnssec_signed"] is True


async def test_rdap_module_flags_registration_hold(monkeypatch) -> None:
    _patch_search(monkeypatch, rdap, "RdapProvider", _summary(statuses=("clientHold",)))
    result = await rdap.RdapModule().run(_context(providers=_providers()), RdapConfig())
    assert any(finding.type == "rdap.registration_hold" for finding in result.findings)


async def test_rdap_module_skips_when_provider_is_disabled(monkeypatch) -> None:
    _patch_search(monkeypatch, rdap, "RdapProvider", _summary())
    result = await rdap.RdapModule().run(
        _context(providers=_providers(disabled=("rdap",))), RdapConfig()
    )
    assert result.status is ModuleStatus.SKIPPED


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ProviderRateLimited("slow down"), ModuleStatus.PARTIAL),
        (ProviderError("broken"), ModuleStatus.ERROR),
    ],
)
async def test_rdap_module_handles_provider_failures(monkeypatch, error, status) -> None:
    _patch_search(monkeypatch, rdap, "RdapProvider", error)
    result = await rdap.RdapModule().run(_context(providers=_providers()), RdapConfig())
    assert result.status is status
    assert result.errors


def test_rdap_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_nameservers"):
        RdapConfig(max_nameservers=0)


def test_rdap_event_year_parser() -> None:
    assert rdap._event_year("2030-08-13T04:00:00Z") == 2030
    assert rdap._event_year("unknown") is None
    assert rdap._event_year(None) is None
