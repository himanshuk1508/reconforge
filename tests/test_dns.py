"""Async DNS resolution with bounded caching and fail-closed errors."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest

from reconforge.core.errors import UnresolvableTarget
from reconforge.net.dns import DnsAddressResolver


class FakeBackend:
    def __init__(self, answers: dict[tuple[str, str], object] | None = None) -> None:
        self.answers = answers or {}
        self.calls: list[tuple[str, str, float]] = []

    async def resolve(self, name: str, rdtype: str, *, lifetime: float) -> object:
        self.calls.append((name, rdtype, lifetime))
        answer = self.answers.get((name, rdtype))
        if isinstance(answer, BaseException):
            raise answer
        if answer is None:
            return ()
        return tuple(SimpleNamespace(address=value) for value in answer)  # type: ignore[arg-type]


async def test_resolver_merges_a_and_aaaa_and_deduplicates() -> None:
    backend = FakeBackend(
        {
            ("example.com", "A"): ["93.184.216.34", "93.184.216.34"],
            ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        }
    )
    resolver = DnsAddressResolver(timeout_s=1.5, backend=backend)
    addresses = await resolver.resolve("Example.COM.")

    assert addresses == (
        ipaddress.ip_address("93.184.216.34"),
        ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946"),
    )
    assert {call[1] for call in backend.calls} == {"A", "AAAA"}
    assert all(call[2] == 1.5 for call in backend.calls)


async def test_resolver_returns_literals_without_querying() -> None:
    backend = FakeBackend()
    resolver = DnsAddressResolver(backend=backend)
    assert await resolver.resolve("[192.0.2.1]") == (ipaddress.ip_address("192.0.2.1"),)
    assert backend.calls == []


async def test_resolver_caches_successful_answers() -> None:
    backend = FakeBackend({("example.com", "A"): ["93.184.216.34"]})
    resolver = DnsAddressResolver(cache_ttl_s=60, backend=backend)

    first = await resolver.resolve("example.com")
    second = await resolver.resolve("example.com")
    assert first == second
    assert len(backend.calls) == 2


async def test_resolver_expires_cached_answers() -> None:
    now = 0.0

    def clock() -> float:
        return now

    backend = FakeBackend({("example.com", "A"): ["93.184.216.34"]})
    resolver = DnsAddressResolver(cache_ttl_s=10, clock=clock, backend=backend)

    await resolver.resolve("example.com")
    now = 11.0
    await resolver.resolve("example.com")
    assert len(backend.calls) == 4


async def test_resolver_can_disable_caching() -> None:
    backend = FakeBackend({("example.com", "A"): ["93.184.216.34"]})
    resolver = DnsAddressResolver(cache_ttl_s=0, backend=backend)

    await resolver.resolve("example.com")
    await resolver.resolve("example.com")
    assert len(backend.calls) == 4


async def test_resolver_tolerates_one_family_failing() -> None:
    backend = FakeBackend(
        {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): TimeoutError("no ipv6"),
        }
    )
    resolver = DnsAddressResolver(backend=backend)
    assert await resolver.resolve("example.com") == (ipaddress.ip_address("93.184.216.34"),)


async def test_resolver_fails_closed_when_nothing_resolves() -> None:
    backend = FakeBackend(
        {
            ("example.com", "A"): TimeoutError("timeout"),
            ("example.com", "AAAA"): TimeoutError("timeout"),
        }
    )
    resolver = DnsAddressResolver(backend=backend)
    with pytest.raises(UnresolvableTarget, match=r"cannot resolve example\.com") as caught:
        await resolver.resolve("example.com")
    assert caught.value.detail is not None
    assert "TimeoutError" in caught.value.detail


async def test_resolver_rejects_invalid_host_names() -> None:
    resolver = DnsAddressResolver(backend=FakeBackend())
    with pytest.raises(UnresolvableTarget, match="cannot resolve"):
        await resolver.resolve("bad host")


async def test_resolver_skips_records_without_usable_addresses() -> None:
    class OddBackend:
        async def resolve(self, name: str, rdtype: str, *, lifetime: float) -> object:
            return (
                SimpleNamespace(address="not-an-ip"),
                SimpleNamespace(address=None),
                object(),
            )

    resolver = DnsAddressResolver(backend=OddBackend())
    with pytest.raises(UnresolvableTarget):
        await resolver.resolve("example.com")


async def test_resolver_validates_constructor_input() -> None:
    with pytest.raises(ValueError):
        DnsAddressResolver(timeout_s=0)


async def test_resolver_evicts_the_oldest_cache_entry() -> None:
    backend = FakeBackend(
        {
            ("a.example", "A"): ["93.184.216.1"],
            ("b.example", "A"): ["93.184.216.2"],
        }
    )
    resolver = DnsAddressResolver(cache_ttl_s=60, max_cache_entries=1, backend=backend)
    await resolver.resolve("a.example")
    await resolver.resolve("b.example")
    await resolver.resolve("a.example")
    assert len(backend.calls) == 6
