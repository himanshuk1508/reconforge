"""DNS record parsing and the record-level DNS client."""

from __future__ import annotations

from types import SimpleNamespace

import dns.exception
import dns.resolver
import pytest

from reconforge.core.errors import NetworkError, RequestTimeout, ValidationError
from reconforge.net.dns import DnsRecord, DnsRecordClient, record_from_rdata


def test_record_from_rdata_parses_addresses() -> None:
    assert record_from_rdata("A", SimpleNamespace(address="93.184.216.34"), ttl=60) == DnsRecord(
        "A", "93.184.216.34", 60
    )
    assert record_from_rdata(
        "AAAA", SimpleNamespace(address="2606:2800:220:1:248:1893:25c8:1946"), ttl=60
    ) == DnsRecord("AAAA", "2606:2800:220:1:248:1893:25c8:1946", 60)


def test_record_from_rdata_normalizes_host_targets() -> None:
    assert record_from_rdata(
        "CNAME", SimpleNamespace(target="WWW.Example.COM."), ttl=30
    ) == DnsRecord("CNAME", "www.example.com", 30)
    assert record_from_rdata("NS", SimpleNamespace(target="ns1.example.com.")) == DnsRecord(
        "NS", "ns1.example.com"
    )
    assert record_from_rdata("PTR", SimpleNamespace(target="host.example.com.")) == DnsRecord(
        "PTR", "host.example.com"
    )


def test_record_from_rdata_parses_mx_and_txt() -> None:
    mx = record_from_rdata(
        "MX", SimpleNamespace(exchange="Mail.Example.COM.", preference=10), ttl=120
    )
    assert mx.value == "mail.example.com"
    assert mx.priority == 10
    assert mx.ttl == 120

    txt = record_from_rdata("TXT", SimpleNamespace(strings=(b"v=spf1 ", b"-all")), ttl=60)
    assert txt.value == "v=spf1 -all"


def test_record_from_rdata_parses_structured_types() -> None:
    soa = record_from_rdata(
        "SOA",
        SimpleNamespace(
            mname="NS1.Example.COM.",
            rname="hostmaster.example.com.",
            serial=2024010101,
            refresh=3600,
            retry=600,
            expire=604800,
            minimum=300,
        ),
        ttl=300,
    )
    assert soa.value == "ns1.example.com"
    assert soa.attributes["serial"] == 2024010101
    assert soa.attributes["rname"] == "hostmaster.example.com"

    caa = record_from_rdata(
        "CAA", SimpleNamespace(tag="issue", value="letsencrypt.org", flags=0), ttl=60
    )
    assert caa.value == "issue:letsencrypt.org"
    assert caa.attributes["flags"] == 0

    ds = record_from_rdata(
        "DS",
        SimpleNamespace(digest="ABCDEF", key_tag=1234, algorithm=13, digest_type=2),
        ttl=60,
    )
    assert ds.value == "abcdef"
    assert ds.attributes == {"key_tag": 1234, "algorithm": 13, "digest_type": 2}

    dnskey = record_from_rdata(
        "DNSKEY",
        SimpleNamespace(key=b"public-key-bytes", flags=257, protocol=3, algorithm=13),
        ttl=60,
    )
    assert dnskey.value == "b'public-key-bytes'"
    assert dnskey.attributes == {"flags": 257, "protocol": 3, "algorithm": 13}

    srv = record_from_rdata(
        "SRV",
        SimpleNamespace(target="Service.Example.COM.", priority=10, weight=5, port=443),
        ttl=60,
    )
    assert srv.value == "service.example.com"
    assert srv.priority == 10
    assert srv.attributes == {"weight": 5, "port": 443}


def test_record_from_rdata_falls_back_to_text() -> None:
    record = record_from_rdata("UNKNOWN", SimpleNamespace(to_text=lambda: "opaque-value"), ttl=5)
    assert record == DnsRecord("UNKNOWN", "opaque-value", 5)


class FakeRecordBackend:
    def __init__(self, answers: dict[tuple[str, str], object]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, str, float]] = []

    async def resolve(self, name: str, rdtype: str, *, lifetime: float) -> object:
        self.calls.append((name, rdtype, lifetime))
        answer = self.answers.get((name, rdtype))
        if isinstance(answer, BaseException):
            raise answer
        return answer or ()


async def test_client_queries_and_parses_records() -> None:
    backend = FakeRecordBackend(
        {
            ("example.com", "A"): (SimpleNamespace(address="93.184.216.34"),),
            ("example.com", "MX"): (SimpleNamespace(exchange="mail.example.com.", preference=10),),
        }
    )
    client = DnsRecordClient(backend=backend)

    addresses = await client.query("Example.COM.", "a")
    mail = await client.query("example.com", "MX")

    assert addresses == (DnsRecord("A", "93.184.216.34"),)
    assert mail[0].value == "mail.example.com"
    assert mail[0].priority == 10
    assert backend.calls == [
        ("example.com", "A", 5.0),
        ("example.com", "MX", 5.0),
    ]


async def test_client_caches_records_until_they_expire() -> None:
    now = 0.0

    def clock() -> float:
        return now

    backend = FakeRecordBackend({("example.com", "A"): (SimpleNamespace(address="93.184.216.34"),)})
    client = DnsRecordClient(cache_ttl_s=10, clock=clock, backend=backend)

    await client.query("example.com", "A")
    await client.query("example.com", "A")
    assert len(backend.calls) == 1

    now = 11.0
    await client.query("example.com", "A")
    assert len(backend.calls) == 2


async def test_client_treats_missing_records_as_an_empty_answer() -> None:
    backend = FakeRecordBackend(
        {
            ("example.com", "A"): dns.resolver.NXDOMAIN(),
            ("example.com", "TXT"): dns.resolver.NoAnswer(),
        }
    )
    client = DnsRecordClient(backend=backend)
    assert await client.query("example.com", "A") == ()
    assert await client.query("example.com", "TXT") == ()


async def test_client_maps_timeouts_and_nameserver_failures() -> None:
    backend = FakeRecordBackend(
        {
            ("example.com", "A"): dns.resolver.LifetimeTimeout(timeout=1.0, errors=[]),
            ("example.com", "MX"): dns.resolver.NoNameservers(),
        }
    )
    client = DnsRecordClient(backend=backend)

    with pytest.raises(RequestTimeout, match="timed out"):
        await client.query("example.com", "A")
    with pytest.raises(NetworkError, match="no nameservers"):
        await client.query("example.com", "MX")


async def test_client_wraps_generic_dns_errors() -> None:
    backend = FakeRecordBackend({("example.com", "A"): dns.exception.DNSException("broken")})
    client = DnsRecordClient(backend=backend)
    with pytest.raises(NetworkError, match="DNS query failed"):
        await client.query("example.com", "A")


async def test_client_rejects_invalid_names_and_types() -> None:
    client = DnsRecordClient(backend=FakeRecordBackend({}))
    with pytest.raises(ValidationError, match="unsupported DNS record type"):
        await client.query("example.com", "MADEUP")
    with pytest.raises(ValidationError):
        await client.query("bad host", "A")


async def test_client_accepts_service_labels_with_underscores() -> None:
    backend = FakeRecordBackend(
        {
            ("_dmarc.example.com", "TXT"): (SimpleNamespace(strings=(b"v=DMARC1; p=none",)),),
            ("default._domainkey.example.com", "TXT"): (
                SimpleNamespace(strings=(b"v=DKIM1; p=key",)),
            ),
        }
    )
    client = DnsRecordClient(backend=backend)

    dmarc = await client.query("_DMARC.Example.COM.", "TXT")
    dkim = await client.query("default._domainkey.example.com", "TXT")

    assert dmarc[0].value == "v=DMARC1; p=none"
    assert dkim[0].value == "v=DKIM1; p=key"
    assert backend.calls == [
        ("_dmarc.example.com", "TXT", 5.0),
        ("default._domainkey.example.com", "TXT", 5.0),
    ]


async def test_client_evicts_the_oldest_cache_entry() -> None:
    backend = FakeRecordBackend(
        {
            ("a.example", "A"): (SimpleNamespace(address="192.0.2.1"),),
            ("b.example", "A"): (SimpleNamespace(address="192.0.2.2"),),
        }
    )
    client = DnsRecordClient(cache_ttl_s=60, max_cache_entries=1, backend=backend)
    await client.query("a.example", "A")
    await client.query("b.example", "A")
    await client.query("a.example", "A")
    assert len(backend.calls) == 3


def test_client_validates_constructor_input() -> None:
    with pytest.raises(ValueError):
        DnsRecordClient(timeout_s=0)
