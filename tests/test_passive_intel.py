"""Reverse DNS, ASN, IP intelligence, email, and technology modules."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ProviderError, ProviderRateLimited
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.passive import asn, emails, ip_intel, ptr, tech
from reconforge.modules.passive.asn import AsnLookupConfig
from reconforge.modules.passive.emails import EmailDiscoveryConfig
from reconforge.modules.passive.ip_intel import IpIntelConfig
from reconforge.modules.passive.ptr import ReverseDnsConfig
from reconforge.modules.passive.tech import TechIntelConfig
from reconforge.net.client import ScopedHttpClient
from reconforge.net.dns import DnsRecord
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.ipwhois import IpIntelSummary
from reconforge.providers.runtime import ProviderRuntime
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
    ips: tuple[str, ...] = (),
) -> ExecutionContext:
    guard, resolver = make_guard(make_scope(domains=domains, ips=ips))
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
        name: ProviderConfig(enabled=name not in disabled)
        for name in ("crtsh", "ipwhois", "rdap", "wayback")
    }
    return ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings=settings,
    )


def _record(rdtype: str, value: str, *, priority: int | None = None, **attributes):
    return DnsRecord(rdtype, value, priority=priority, attributes=attributes)


# -- passive.ptr ----------------------------------------------------------


async def test_ptr_module_creates_ip_and_confirmed_host_assets() -> None:
    reverse = "34.216.184.93.in-addr.arpa"
    dns = FakeDns(
        {
            ("example.com", "A"): (_record("A", "93.184.216.34"),),
            (reverse, "PTR"): (_record("PTR", "edge.example.com"),),
            ("edge.example.com", "A"): (_record("A", "93.184.216.34"),),
        }
    )
    result = await ptr.ReverseDnsModule().run(_context(dns=dns), ReverseDnsConfig())

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert assets["93.184.216.34"].kind is AssetKind.IP
    assert assets["edge.example.com"].kind is AssetKind.SUBDOMAIN
    assert assets["edge.example.com"].attributes["forward_confirmed"] is True
    assert result.findings[0].type == "ptr.reverse_dns"
    assert result.findings[0].evidence["confirmed"] == 1
    assert result.metrics["names"] == 1


async def test_ptr_module_marks_a_name_that_does_not_forward_confirm() -> None:
    reverse = "34.216.184.93.in-addr.arpa"
    dns = FakeDns(
        {
            ("example.com", "A"): (_record("A", "93.184.216.34"),),
            (reverse, "PTR"): (_record("PTR", "stale.example.com"),),
            ("stale.example.com", "A"): (_record("A", "198.51.100.7"),),
        }
    )
    result = await ptr.ReverseDnsModule().run(_context(dns=dns), ReverseDnsConfig())

    asset = next(asset for asset in result.assets if asset.value == "stale.example.com")
    assert asset.attributes["forward_confirmed"] is False
    assert result.metrics["unconfirmed"] == 1
    assert any("forward-confirm" in note for note in result.notes)


async def test_ptr_module_returns_partial_when_one_reverse_query_fails() -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (
                _record("A", "93.184.216.34"),
                _record("A", "8.8.8.8"),
            ),
            ("8.8.8.8.in-addr.arpa", "PTR"): (_record("PTR", "dns.google"),),
        },
        {("34.216.184.93.in-addr.arpa", "PTR"): NetworkError("ptr failure")},
    )
    result = await ptr.ReverseDnsModule().run(_context(dns=dns), ReverseDnsConfig())

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors[0].code == "network.error"
    assert any(asset.value == "dns.google" for asset in result.assets)


async def test_ptr_module_raises_when_every_reverse_query_fails() -> None:
    dns = FakeDns(
        {("example.com", "A"): (_record("A", "93.184.216.34"),)},
        {("34.216.184.93.in-addr.arpa", "PTR"): NetworkError("down")},
    )
    with pytest.raises(NetworkError, match="all reverse DNS queries failed"):
        await ptr.ReverseDnsModule().run(_context(dns=dns), ReverseDnsConfig())


async def test_ptr_module_accepts_an_ip_target_without_resolving() -> None:
    dns = FakeDns({("8.8.8.8.in-addr.arpa", "PTR"): (_record("PTR", "dns.google"),)})
    result = await ptr.ReverseDnsModule().run(
        _context(target="8.8.8.8", dns=dns), ReverseDnsConfig()
    )

    assert result.status is ModuleStatus.OK
    assert ("8.8.8.8", "A") not in dns.calls
    assert any(asset.value == "dns.google" for asset in result.assets)


def test_ptr_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_addresses"):
        ReverseDnsConfig(max_addresses=0)
    with pytest.raises(ValueError, match="max_names_per_address"):
        ReverseDnsConfig(max_names_per_address=0)
    with pytest.raises(ValueError, match="forward_confirm"):
        ReverseDnsConfig(forward_confirm="yes")  # type: ignore[arg-type]


# -- passive.asn ----------------------------------------------------------


async def test_asn_module_maps_origin_and_organisation() -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (_record("A", "8.8.8.8"),),
            ("8.8.8.8.origin.asn.cymru.com", "TXT"): (
                _record("TXT", "15169 | 8.8.8.0/24 | US | arin | 1992-12-01"),
            ),
            ("AS15169.asn.cymru.com", "TXT"): (
                _record("TXT", "15169 | US | arin | 2000-03-30 | GOOGLE, US"),
            ),
        }
    )
    result = await asn.AsnLookupModule().run(_context(dns=dns), AsnLookupConfig())

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert assets["8.8.8.8"].kind is AssetKind.IP
    assert assets["8.8.8.0/24"].kind is AssetKind.NETBLOCK
    assert assets["8.8.8.0/24"].in_scope is False
    assert assets["AS15169"].kind is AssetKind.ASN
    assert assets["GOOGLE"].kind is AssetKind.ORGANIZATION
    assert assets["GOOGLE"].normalized == "google"
    finding = result.findings[0]
    assert finding.type == "asn.mapping"
    assert finding.evidence["origins"][0]["asn"] == "AS15169"
    assert finding.evidence["origins"][0]["organisation"] == "GOOGLE"


async def test_asn_module_marks_a_fully_allowed_netblock_in_scope() -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (_record("A", "8.8.8.8"),),
            ("8.8.8.8.origin.asn.cymru.com", "TXT"): (
                _record("TXT", "15169 | 8.8.8.0/24 | US | arin | 1992-12-01"),
            ),
            ("AS15169.asn.cymru.com", "TXT"): (
                _record("TXT", "15169 | US | arin | 2000-03-30 | GOOGLE, US"),
            ),
        }
    )
    result = await asn.AsnLookupModule().run(
        _context(dns=dns, ips=("8.8.8.0/24",)), AsnLookupConfig()
    )

    assets = {asset.value: asset for asset in result.assets}
    assert assets["8.8.8.0/24"].in_scope is True
    assert assets["AS15169"].in_scope is True


async def test_asn_module_rejects_a_netblock_that_overlaps_a_denied_range() -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (_record("A", "8.8.8.8"),),
            ("8.8.8.8.origin.asn.cymru.com", "TXT"): (
                _record("TXT", "15169 | 8.8.8.0/24 | US | arin | 1992-12-01"),
            ),
        }
    )
    guard, resolver = make_guard(
        make_scope(domains=("example.com",), ips=("8.0.0.0/8",), deny_ips=("8.8.8.0/24",))
    )
    ctx = ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.passive"),
        target="example.com",
        dns=dns,
    )
    result = await asn.AsnLookupModule().run(ctx, AsnLookupConfig(include_names=False))

    assets = {asset.value: asset for asset in result.assets}
    assert assets["8.8.8.0/24"].in_scope is False


def test_asn_origin_query_handles_ipv4_and_ipv6() -> None:
    assert asn._origin_query("8.8.8.8") == "8.8.8.8.origin.asn.cymru.com"
    ipv6 = asn._origin_query("2001:4860:4860::8888")
    assert ipv6.endswith(".origin6.asn.cymru.com")
    assert len(ipv6.removesuffix(".origin6.asn.cymru.com").split(".")) == 32


async def test_asn_module_returns_partial_when_one_origin_query_fails() -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (
                _record("A", "8.8.8.8"),
                _record("A", "1.1.1.1"),
            ),
            ("8.8.8.8.origin.asn.cymru.com", "TXT"): (
                _record("TXT", "15169 | 8.8.8.0/24 | US | arin | 1992-12-01"),
            ),
        },
        {("1.1.1.1.origin.asn.cymru.com", "TXT"): NetworkError("origin failure")},
    )
    result = await asn.AsnLookupModule().run(_context(dns=dns), AsnLookupConfig())

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert result.metrics["origins"] == 1


async def test_asn_module_raises_when_every_origin_query_fails() -> None:
    dns = FakeDns(
        {("example.com", "A"): (_record("A", "8.8.8.8"),)},
        {("8.8.8.8.origin.asn.cymru.com", "TXT"): NetworkError("down")},
    )
    with pytest.raises(NetworkError, match="all ASN origin queries failed"):
        await asn.AsnLookupModule().run(_context(dns=dns), AsnLookupConfig())


async def test_asn_module_skips_non_global_addresses() -> None:
    dns = FakeDns({("example.com", "A"): (_record("A", "10.0.0.1"),)})
    result = await asn.AsnLookupModule().run(_context(dns=dns), AsnLookupConfig())

    assert result.status is ModuleStatus.OK
    assert result.metrics["origins"] == 0
    assert ("10.0.0.1.origin.asn.cymru.com", "TXT") not in dns.calls


def test_asn_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_addresses"):
        AsnLookupConfig(max_addresses=0)
    with pytest.raises(ValueError, match="max_origins"):
        AsnLookupConfig(max_origins=0)


def test_asn_parsers_handle_frozen_team_cymru_records() -> None:
    fixture = json.loads(
        (Path(__file__).parent / "fixtures" / "passive" / "team_cymru_dns.json").read_text(
            encoding="utf-8"
        )
    )

    origin_v4 = asn._parse_origin_text(fixture["origin_v4"])
    assert origin_v4 is not None
    assert (origin_v4.asn, origin_v4.prefix) == ("AS15169", "8.8.8.0/24")
    assert (origin_v4.country, origin_v4.registry) == ("US", "arin")
    assert origin_v4.allocated == "1992-12-01"

    origin_v6 = asn._parse_origin_text(fixture["origin_v6"])
    assert origin_v6 is not None
    assert (origin_v6.asn, origin_v6.prefix) == ("AS15169", "2001:4860::/32")

    # A multi-origin answer lists several ASNs in one field; the parser keeps
    # the first token rather than guessing which origin is authoritative.
    multi = asn._parse_origin_text(fixture["multi_origin"])
    assert multi is not None
    assert (multi.asn, multi.prefix) == ("AS13335", "8.8.8.0/24")

    assert asn._parse_origin_text(fixture["malformed"]) is None

    name = asn._parse_asn_name((_record("TXT", fixture["asn_name"]),), "AS15169")
    assert name is not None
    assert name.organisation == "GOOGLE - Google LLC"
    assert (name.country, name.registry) == ("US", "arin")

    assert asn._parse_asn_name((_record("TXT", fixture["malformed"]),), "AS15169") is None


# -- passive.ipintel ------------------------------------------------------


def _ip_summary(**overrides) -> IpIntelSummary:
    values = {
        "ip": "8.8.8.8",
        "kind": "IPv4",
        "continent": "North America",
        "country": "United States",
        "country_code": "US",
        "region": "California",
        "city": "San Jose",
        "latitude": 37.3393939,
        "longitude": -121.8949553,
        "asn": "AS15169",
        "organisation": "Google LLC",
        "isp": "Google LLC",
        "domain": "google.com",
    }
    values.update(overrides)
    return IpIntelSummary(**values)


def _patch_ip_provider(monkeypatch, outcomes: dict[str, object]) -> list[str]:
    calls: list[str] = []

    class Fake:
        def __init__(self, runtime) -> None:
            self.runtime = runtime

        async def lookup(self, address: str) -> object:
            calls.append(address)
            outcome = outcomes[address]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

    monkeypatch.setattr(ip_intel, "IpWhoisProvider", Fake)
    return calls


async def test_ipintel_module_creates_address_and_organisation_assets(monkeypatch) -> None:
    dns = FakeDns({("example.com", "A"): (_record("A", "8.8.8.8"),)})
    _patch_ip_provider(monkeypatch, {"8.8.8.8": _ip_summary()})
    result = await ip_intel.IpIntelModule().run(
        _context(dns=dns, providers=_providers()), IpIntelConfig()
    )

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert assets["8.8.8.8"].kind is AssetKind.IP
    assert assets["AS15169"].kind is AssetKind.ASN
    assert assets["Google LLC"].kind is AssetKind.ORGANIZATION
    finding = result.findings[0]
    assert finding.type == "ipintel.geolocation"
    assert finding.evidence["country_code"] == "US"
    assert "ipwho.is" in finding.references[0]


async def test_ipintel_module_skips_when_provider_is_disabled(monkeypatch) -> None:
    _patch_ip_provider(monkeypatch, {})
    result = await ip_intel.IpIntelModule().run(
        _context(providers=_providers(disabled=("ipwhois",))), IpIntelConfig()
    )
    assert result.status is ModuleStatus.SKIPPED


async def test_ipintel_module_returns_partial_when_one_lookup_fails(monkeypatch) -> None:
    dns = FakeDns(
        {
            ("example.com", "A"): (
                _record("A", "8.8.8.8"),
                _record("A", "1.1.1.1"),
            )
        }
    )
    _patch_ip_provider(
        monkeypatch,
        {
            "8.8.8.8": _ip_summary(),
            "1.1.1.1": ProviderError("lookup failed"),
        },
    )
    result = await ip_intel.IpIntelModule().run(
        _context(dns=dns, providers=_providers()), IpIntelConfig()
    )

    assert result.status is ModuleStatus.PARTIAL
    assert len(result.errors) == 1
    assert result.metrics["lookups"] == 1


async def test_ipintel_module_fails_when_every_lookup_fails(monkeypatch) -> None:
    dns = FakeDns({("example.com", "A"): (_record("A", "8.8.8.8"),)})
    _patch_ip_provider(monkeypatch, {"8.8.8.8": ProviderError("broken")})
    result = await ip_intel.IpIntelModule().run(
        _context(dns=dns, providers=_providers()), IpIntelConfig()
    )

    assert result.status is ModuleStatus.ERROR
    assert result.errors


async def test_ipintel_module_treats_a_rate_limit_as_partial(monkeypatch) -> None:
    dns = FakeDns({("example.com", "A"): (_record("A", "8.8.8.8"),)})
    _patch_ip_provider(monkeypatch, {"8.8.8.8": ProviderRateLimited("slow down")})
    result = await ip_intel.IpIntelModule().run(
        _context(dns=dns, providers=_providers()), IpIntelConfig()
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors[0].code == "provider.rate_limited"


async def test_ipintel_module_never_sends_private_addresses(monkeypatch) -> None:
    dns = FakeDns({("example.com", "A"): (_record("A", "10.0.0.1"),)})
    calls = _patch_ip_provider(monkeypatch, {})
    result = await ip_intel.IpIntelModule().run(
        _context(dns=dns, providers=_providers()), IpIntelConfig()
    )

    assert result.status is ModuleStatus.OK
    assert calls == []
    assert any("globally routable" in note for note in result.notes)


def test_ipintel_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_addresses"):
        IpIntelConfig(max_addresses=0)


# -- passive.emails -------------------------------------------------------


async def test_email_module_extracts_dmarc_txt_and_soa_addresses() -> None:
    dns = FakeDns(
        {
            ("example.com", "TXT"): (
                _record("TXT", "v=spf1 -all"),
                _record("TXT", "contact mailto:abuse@example.com"),
            ),
            ("_dmarc.example.com", "TXT"): (
                _record(
                    "TXT",
                    "v=DMARC1; p=reject; rua=mailto:dmarc@example.com!10m,"
                    "mailto:reports@vendor.example.net; ruf=mailto:forensics@example.com",
                ),
            ),
            ("example.com", "SOA"): (
                _record("SOA", "ns1.example.com", rname="hostmaster.example.com"),
            ),
        }
    )
    result = await emails.EmailDiscoveryModule().run(_context(dns=dns), EmailDiscoveryConfig())

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {
        "abuse@example.com",
        "dmarc@example.com",
        "forensics@example.com",
        "hostmaster@example.com",
    }
    assert "reports@vendor.example.net" not in assets
    assert assets["dmarc@example.com"].attributes["sources"] == ["dmarc"]
    assert assets["dmarc@example.com"].attributes["confidence"] == "high"
    assert assets["hostmaster@example.com"].attributes["confidence"] == "low"
    assert assets["abuse@example.com"].attributes["role_account"] is True
    finding_types = {finding.type for finding in result.findings}
    assert {"email.discovered", "email.role_accounts"} <= finding_types


async def test_email_module_returns_partial_when_one_query_fails() -> None:
    dns = FakeDns(
        {("_dmarc.example.com", "TXT"): (_record("TXT", "v=DMARC1; p=none"),)},
        {("example.com", "TXT"): NetworkError("txt failure")},
    )
    result = await emails.EmailDiscoveryModule().run(_context(dns=dns), EmailDiscoveryConfig())

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors


async def test_email_module_raises_when_every_query_fails() -> None:
    dns = FakeDns(
        errors={
            ("example.com", "TXT"): NetworkError("down"),
            ("_dmarc.example.com", "TXT"): NetworkError("down"),
            ("example.com", "SOA"): NetworkError("down"),
        }
    )
    with pytest.raises(NetworkError, match="all email discovery queries failed"):
        await emails.EmailDiscoveryModule().run(_context(dns=dns), EmailDiscoveryConfig())


def test_email_module_config_bounds() -> None:
    with pytest.raises(ValueError, match="max_emails"):
        EmailDiscoveryConfig(max_emails=0)
    with pytest.raises(ValueError, match="include_soa"):
        EmailDiscoveryConfig(include_soa="yes")  # type: ignore[arg-type]


# -- passive.tech ---------------------------------------------------------


async def test_tech_module_matches_dns_mail_and_hosting_signatures() -> None:
    dns = FakeDns(
        {
            ("example.com", "NS"): (_record("NS", "ns-1.awsdns-00.com"),),
            ("example.com", "MX"): (_record("MX", "aspmx.l.google.com", priority=10),),
            ("example.com", "TXT"): (_record("TXT", "MS=ms12345"),),
            ("www.example.com", "CNAME"): (_record("CNAME", "example.github.io"),),
        }
    )
    result = await tech.TechIntelModule().run(_context(dns=dns), TechIntelConfig())

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert assets["Amazon Route 53"].attributes["category"] == "dns"
    assert assets["Google Workspace"].attributes["category"] == "mail"
    assert assets["Microsoft 365"].attributes["category"] == "verification"
    assert assets["GitHub Pages"].attributes["sources"] == ["cname"]
    assert result.metrics["technologies"] == 4
    assert result.findings[0].type == "tech.detected"


async def test_tech_module_returns_partial_when_one_query_fails() -> None:
    dns = FakeDns(
        {("example.com", "MX"): (_record("MX", "aspmx.l.google.com", priority=10),)},
        {("example.com", "NS"): NetworkError("ns failure")},
    )
    result = await tech.TechIntelModule().run(_context(dns=dns), TechIntelConfig())

    assert result.status is ModuleStatus.PARTIAL
    assert result.metrics["technologies"] == 1


async def test_tech_module_raises_when_every_query_fails() -> None:
    errors = {
        (name, rdtype): NetworkError("down")
        for name, rdtype in (
            ("example.com", "NS"),
            ("example.com", "MX"),
            ("example.com", "TXT"),
            ("example.com", "CNAME"),
            ("www.example.com", "CNAME"),
        )
    }
    with pytest.raises(NetworkError, match="all technology intelligence queries failed"):
        await tech.TechIntelModule().run(_context(dns=FakeDns(errors=errors)), TechIntelConfig())


async def test_tech_module_reports_no_findings_without_matches() -> None:
    result = await tech.TechIntelModule().run(_context(dns=FakeDns()), TechIntelConfig())
    assert result.status is ModuleStatus.OK
    assert result.findings == ()
    assert any("no public DNS signature" in note for note in result.notes)


def test_tech_config_validates_probe_names_and_bounds() -> None:
    with pytest.raises(ValueError, match="invalid probe name"):
        TechIntelConfig(probe_names=("bad name",))
    with pytest.raises(ValueError, match="max_technologies"):
        TechIntelConfig(max_technologies=0)
